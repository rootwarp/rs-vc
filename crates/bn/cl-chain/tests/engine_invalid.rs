//! Engine verdicts on fork choice (ARCH §8a). The mock EL and the block builders are those of
//! `support/el.rs`. A [`Sink`] records each forkchoiceUpdated and forwards it to the mock EL.
//!
//! The exit-5 matrix is `{VALID, INVALID, SYNCING, ACCEPTED}` × `{head FULL, head EMPTY}`.
//! INVALID, SYNCING and ACCEPTED on a FULL head are
//! [`invalid_moves_head_to_empty`], [`syncing_stays_optimistic`] and
//! [`accepted_stays_optimistic`]. [`valid_full_head`] and the four `*_empty_head` tests are the
//! cells those three do not cover. Each cell asserts the head, its `payload_status`, the
//! optimistic flag and the forkchoiceUpdated hashes.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::core::{ChainCore, Head, Outcome};
use cl_chain::engine::client::FcuOutcome;
use cl_chain::engine::fcu::{ForkchoiceArgs, ForkchoiceSink, PayloadStatus, CUSTODY_COLUMN_BYTES};
use cl_chain::engine::verdict::ExecutionStatus;
use consensus_types::gloas::Checkpoint;
use consensus_types::primitives::{Bytes32, Hash32};
use consensus_types::Minimal;
use el::{
    commit_all, envelope, full_child, full_child_at, hash, invalid_on, payload_block, ready, root,
    sealed, step, Block, El, Item,
};
use ethswarm_proto::engine as pb;
use fork_choice::invalidate_after_latest_valid_hash;
use fork_choice::is_justified_on_invalid_payload;
use fork_choice::is_payload_verified;
use fork_choice::testing::{
    mark_payload_verified, set_finalized_checkpoint, set_justified_checkpoint,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::{fixture, Answer, FakeVerify};
use testkit::mock_el::Reply;

/// Any custody set: each forkchoiceUpdated carries it as configured.
const CUSTODY: [u8; CUSTODY_COLUMN_BYTES] = [0x3c; CUSTODY_COLUMN_BYTES];
/// How long a test waits for something that should happen.
const WAIT: Duration = Duration::from_secs(20);
/// How long a test waits to see that nothing more happens.
const QUIET: Duration = Duration::from_millis(300);

/// Records each forkchoiceUpdated and forwards it to an `FcuSender`.
#[derive(Clone, Default)]
struct Sink {
    sent: Arc<Mutex<Vec<ForkchoiceArgs>>>,
    halted: Arc<AtomicBool>,
    fcu: Option<Arc<cl_chain::engine::client::FcuSender>>,
    script: Arc<Mutex<Option<FcuOutcome>>>,
}

impl Sink {
    fn to(el: &El) -> Self {
        Self {
            fcu: Some(Arc::new(el.fcu())),
            ..Self::default()
        }
    }

    fn sent(&self) -> Vec<ForkchoiceArgs> {
        self.sent.lock().unwrap().clone()
    }

    fn halted(&self) -> bool {
        self.halted.load(Ordering::SeqCst)
    }

    fn script(&self, outcome: FcuOutcome) {
        *self.script.lock().unwrap() = Some(outcome);
    }

    fn take_fcu(&self) -> Option<FcuOutcome> {
        self.fcu.as_ref()?.take_outcome()
    }

    async fn answered(&self, args: &ForkchoiceArgs) {
        let mut outcomes = self.fcu.as_ref().expect("a sender").outcomes();
        let answered = outcomes.wait_for(|o| o.as_ref().is_some_and(|o| o.args == *args));
        drop(
            tokio::time::timeout(WAIT, answered)
                .await
                .expect("the sender must get an answer")
                .unwrap(),
        );
    }
}

impl ForkchoiceSink for Sink {
    fn send(&self, args: ForkchoiceArgs) {
        self.sent.lock().unwrap().push(args);
        if let Some(fcu) = &self.fcu {
            fcu.send(args);
        }
    }

    fn take_outcome(&self) -> Option<FcuOutcome> {
        if let Some(outcome) = self.script.lock().unwrap().take() {
            return Some(outcome);
        }
        self.fcu.as_ref()?.take_outcome()
    }

    fn halt(&self) {
        self.halted.store(true, Ordering::SeqCst);
        if let Some(fcu) = &self.fcu {
            fcu.halt();
        }
    }
}

fn head_of(block: &Block, payload_status: PayloadStatus) -> Head {
    Head {
        block_root: root(block),
        slot: block.message.slot,
        state_root: block.message.state_root,
        payload_status,
    }
}

fn parent_hash(block: &Block) -> Hash32 {
    block
        .message
        .body
        .signed_execution_payload_bid
        .message
        .parent_block_hash
}

/// A sibling of `block` with the same bid, so the same payload hash.
fn sibling(
    config: &network_config::ChainConfig,
    block: &Block,
    parent_post: &consensus_types::gloas::BeaconState<Minimal>,
) -> (Block, consensus_types::gloas::BeaconState<Minimal>) {
    let mut block = block.clone();
    block.message.body.graffiti = Bytes32::repeat_byte(0x5c);
    sealed(parent_post, block, config)
}

async fn el_sees_head(el: &El, head: Hash32) {
    tokio::time::timeout(WAIT, async {
        while el.forkchoice_updates().last().is_none_or(|u| u[0] != head) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "the mock EL must get head {head:?}, it got {:?}",
            el.forkchoice_updates()
        )
    });
}

/// `true` when the payload `hash` is recorded optimistic (`SYNCING` or `ACCEPTED`).
fn is_optimistic(core: &ChainCore<Minimal>, hash: Hash32) -> bool {
    core.execution_statuses().status(&hash) == Some(ExecutionStatus::Optimistic)
}

/// The execution hash fork choice sends for the justified or finalized block `root`: its bid
/// `parent_block_hash`, or the zero hash when the store has no bid.
fn checkpoint_parent(core: &ChainCore<Minimal>, root: consensus_types::primitives::Root) -> Hash32 {
    core.fork_choice()
        .block(root)
        .map(|block| {
            block
                .body
                .signed_execution_payload_bid
                .message
                .parent_block_hash
        })
        .unwrap_or(Hash32::ZERO)
}

/// The last forkchoiceUpdated has head `head`, the safe and finalized hashes of the store, and
/// the custody set. The mock EL has that same triple.
async fn assert_fcu_hashes(core: &ChainCore<Minimal>, el: &El, sink: &Sink, head: Hash32) {
    let safe = checkpoint_parent(core, core.fork_choice().justified_checkpoint().root);
    let finalized = checkpoint_parent(core, core.fork_choice().finalized_checkpoint().root);
    let sent = *sink.sent().last().expect("an FCU was sent");
    assert_eq!(
        (
            sent.head_block_hash,
            sent.safe_block_hash,
            sent.finalized_block_hash,
            sent.custody_columns,
        ),
        (head, safe, finalized, CUSTODY)
    );
    assert_eq!(core.forkchoice_sent(), Some(sent));
    el_sees_head(el, head).await;
    assert_eq!(
        el.forkchoice_updates().last().copied(),
        Some([head, safe, finalized])
    );
}

/// The payload of `block` imported on `reply`, and the forkchoiceUpdated of its FULL head answered.
struct Imported {
    el: El,
    sink: Sink,
    core: ChainCore<Minimal>,
    verify: Arc<FakeVerify>,
    block: Block,
}

async fn import_answered(
    n: u8,
    reply: Reply,
    fcu: impl FnOnce(&consensus_types::gloas::BeaconState<Minimal>) -> Reply,
) -> Imported {
    let el = El::start().await;
    let f = fixture();
    let (block, post) = payload_block(&f, n, 1);
    let support::Fixture { core, config, .. } = f;
    let sink = Sink::to(&el);
    let verify = FakeVerify::new(Answer::Valid);
    let core = ready(core, &el).with_forkchoice_sink(sink.clone(), CUSTODY);
    el.answer(hash(n), reply);
    el.mock.on_forkchoice_updated(hash(n).0, fcu(&post));
    let core = commit_all(core, &[&block], &verify).await;
    let (outcome, core) = step(core, envelope(&config, &block, &post), &verify).await;
    assert_eq!(
        outcome,
        Outcome::PayloadVerified {
            block_root: root(&block)
        }
    );
    assert_eq!(core.head(), head_of(&block, PayloadStatus::Full));
    let full = *sink.sent().last().unwrap();
    assert_eq!(full.head_block_hash, hash(n));
    sink.answered(&full).await;
    Imported {
        el,
        sink,
        core,
        verify,
        block,
    }
}

/// INVALID for an optimistic FULL head moves the head to that block's EMPTY node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_moves_head_to_empty() {
    let t = import_answered(0x31, Reply::Syncing, invalid_on).await;
    let parent = parent_hash(&t.block);
    let (outcome, core) = step(t.core, Item::Gossip, &t.verify).await;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    assert!(!core.execution_statuses().el_contradiction());
    assert_eq!(
        core.execution_statuses().status(&hash(0x31)),
        Some(ExecutionStatus::Invalid)
    );
    assert!(!is_payload_verified(core.fork_choice(), root(&t.block)));
    assert_eq!(core.head(), head_of(&t.block, PayloadStatus::Empty));
    assert!(!is_optimistic(&core, hash(0x31)));
    assert_fcu_hashes(&core, &t.el, &t.sink, parent).await;
}

/// Three FULL payloads. INVALID for the last, with the first as `latestValidHash`, drops the
/// two after that hash. The first stays verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lvh_prunes_descendants() {
    let el = El::start().await;
    let f = fixture();
    let (a, a_post) = payload_block(&f, 0x41, 1);
    let (b, b_post) = full_child(&f, &a, &a_post, 0x42);
    let (c, c_post) = full_child_at(&f.config, &b, &b_post, 3, 0x43);
    let support::Fixture { core, config, .. } = f;
    let sink = Sink::to(&el);
    let verify = FakeVerify::new(Answer::Valid);
    let core = ready(core, &el).with_forkchoice_sink(sink.clone(), CUSTODY);
    for n in [0x41, 0x42] {
        el.answer(hash(n), Reply::Syncing);
    }
    let core = commit_all(core, &[&a], &verify).await;
    let (outcome, core) = step(core, envelope(&config, &a, &a_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::PayloadVerified { .. }),
        "{outcome:?}"
    );
    let core = commit_all(core, &[&b], &verify).await;
    let (outcome, core) = step(core, envelope(&config, &b, &b_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::PayloadVerified { .. }),
        "{outcome:?}"
    );
    let core = commit_all(core, &[&c], &verify).await;
    el.answer(
        hash(0x43),
        Reply::Invalid {
            lvh: Some(hash(0x41).0),
        },
    );
    let (outcome, core) = step(core, envelope(&config, &c, &c_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::InvalidEnvelope(_)),
        "{outcome:?}"
    );
    let statuses = core.execution_statuses();
    assert!(!statuses.el_contradiction());
    assert_eq!(statuses.status(&hash(0x41)), Some(ExecutionStatus::Valid));
    assert_eq!(statuses.status(&hash(0x42)), Some(ExecutionStatus::Invalid));
    assert_eq!(statuses.status(&hash(0x43)), Some(ExecutionStatus::Invalid));
    let store = core.fork_choice();
    assert!(is_payload_verified(store, root(&a)));
    assert!(!is_payload_verified(store, root(&b)));
    assert!(!is_payload_verified(store, root(&c)));
    let head = core.head();
    assert!(
        head.payload_status != PayloadStatus::Full || head.block_root == root(&a),
        "a FULL head can only be the latest-valid block: {head:?}"
    );
    assert_ne!(head.block_root, root(&c));
}

/// A forkchoiceUpdated INVALID with a null `latestValidHash` drops only the FULL head block.
/// The execution hash stays optimistic, so an ancestor and a same-hash sibling stay verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lvh_null_invalidates_only_block() {
    let el = El::start().await;
    let f = fixture();
    let (ancestor, ancestor_post) = payload_block(&f, 0x11, 1);
    let (block, post) = full_child(&f, &ancestor, &ancestor_post, 0x22);
    let (twin, twin_post) = sibling(&f.config, &block, &ancestor_post);
    let support::Fixture { core, config, .. } = f;
    let sink = Sink::to(&el);
    let verify = FakeVerify::new(Answer::Valid);
    let core = ready(core, &el).with_forkchoice_sink(sink.clone(), CUSTODY);
    el.answer(hash(0x11), Reply::Syncing);
    el.answer(hash(0x22), Reply::Syncing);
    let core = commit_all(core, &[&ancestor], &verify).await;
    let (outcome, core) = step(core, envelope(&config, &ancestor, &ancestor_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::PayloadVerified { .. }),
        "{outcome:?}"
    );
    let core = commit_all(core, &[&block, &twin], &verify).await;
    let (outcome, core) = step(core, envelope(&config, &block, &post), &verify).await;
    assert!(
        matches!(outcome, Outcome::PayloadVerified { .. }),
        "{outcome:?}"
    );
    let (outcome, core) = step(core, envelope(&config, &twin, &twin_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::PayloadVerified { .. }),
        "{outcome:?}"
    );
    assert_eq!(core.head().payload_status, PayloadStatus::Full);
    let head_root = core.head().block_root;
    let other = if head_root == root(&block) {
        root(&twin)
    } else {
        root(&block)
    };
    let full = *sink.sent().last().unwrap();
    assert_eq!(full.head_block_hash, hash(0x22));
    sink.answered(&full).await;
    let mut answer = sink.take_fcu().expect("the FULL head answer");
    answer.response.status = Some(pb::PayloadStatus {
        status: pb::PayloadStatusKind::Invalid as i32,
        latest_valid_hash: Vec::new(),
        validation_error: String::new(),
    });
    sink.script(answer);

    let (outcome, core) = step(core, Item::Gossip, &verify).await;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    let statuses = core.execution_statuses();
    assert!(!statuses.el_contradiction());
    assert!(!sink.halted());
    assert_eq!(
        statuses.status(&hash(0x22)),
        Some(ExecutionStatus::Optimistic),
        "a null latestValidHash must not mark the execution hash Invalid"
    );
    assert_eq!(
        statuses.status(&hash(0x11)),
        Some(ExecutionStatus::Optimistic)
    );
    let store = core.fork_choice();
    assert!(
        !is_payload_verified(store, head_root),
        "only the head block leaves the store"
    );
    assert!(
        is_payload_verified(store, other),
        "the same-hash sibling stays"
    );
    assert!(
        is_payload_verified(store, root(&ancestor)),
        "the ancestor stays"
    );
}

/// SYNCING imports the payload and leaves it optimistic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn syncing_stays_optimistic() {
    stays_optimistic(Reply::Syncing, |_| Reply::Syncing).await;
}

/// ACCEPTED imports the payload and leaves it optimistic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_stays_optimistic() {
    stays_optimistic(Reply::Accepted, |_| Reply::Accepted).await;
}

async fn stays_optimistic(
    reply: Reply,
    fcu: impl FnOnce(&consensus_types::gloas::BeaconState<Minimal>) -> Reply,
) {
    let t = import_answered(0x51, reply, fcu).await;
    let (outcome, core) = step(t.core, Item::Gossip, &t.verify).await;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    let statuses = core.execution_statuses();
    assert_eq!(
        statuses.status(&hash(0x51)),
        Some(ExecutionStatus::Optimistic)
    );
    assert!(is_optimistic(&core, hash(0x51)));
    assert!(!statuses.el_contradiction());
    assert_eq!(statuses.invalid_won_alerts(), 0);
    assert!(is_payload_verified(core.fork_choice(), root(&t.block)));
    assert_eq!(core.head(), head_of(&t.block, PayloadStatus::Full));
    assert!(!t.sink.halted());
    assert_fcu_hashes(&core, &t.el, &t.sink, hash(0x51)).await;
}

/// VALID on a FULL head leaves that head FULL, records the payload Valid, and keeps the
/// forkchoiceUpdated head on the payload hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn valid_full_head() {
    let t = import_answered(0x91, Reply::Valid, |_| Reply::Valid).await;
    let (outcome, core) = step(t.core, Item::Gossip, &t.verify).await;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    assert_eq!(
        core.execution_statuses().status(&hash(0x91)),
        Some(ExecutionStatus::Valid)
    );
    assert!(!is_optimistic(&core, hash(0x91)));
    assert!(!core.execution_statuses().el_contradiction());
    assert_eq!(core.execution_statuses().invalid_won_alerts(), 0);
    assert!(is_payload_verified(core.fork_choice(), root(&t.block)));
    assert_eq!(core.head(), head_of(&t.block, PayloadStatus::Full));
    assert!(!t.sink.halted());
    assert!(
        t.sink.take_fcu().is_none(),
        "the forkchoiceUpdated answer was applied"
    );
    assert_fcu_hashes(&core, &t.el, &t.sink, hash(0x91)).await;
}

/// An EMPTY head has no imported payload. Each Engine status on its forkchoiceUpdated leaves
/// the head EMPTY, records nothing, and does not move the forkchoiceUpdated head hash.
///
/// INVALID names a `latestValidHash` this store does not have. That call's head hash is the
/// bid's parent, which this fixture does not put in the execution table, so the answer records
/// nothing and is not a finality contradiction. VALID, SYNCING and ACCEPTED are ignored.
async fn empty_head_keeps(n: u8, reply: Reply) {
    let el = El::start().await;
    let f = fixture();
    let (block, _) = payload_block(&f, n, 1);
    let support::Fixture { core, .. } = f;
    let sink = Sink::to(&el);
    let verify = FakeVerify::new(Answer::Valid);
    let parent = parent_hash(&block);
    el.mock.on_forkchoice_updated(parent.0, reply);
    let core = ready(core, &el).with_forkchoice_sink(sink.clone(), CUSTODY);
    let core = commit_all(core, &[&block], &verify).await;
    assert_eq!(core.head(), head_of(&block, PayloadStatus::Empty));
    let sent = *sink.sent().last().expect("the EMPTY forkchoiceUpdated");
    assert_eq!(sent.head_block_hash, parent);
    sink.answered(&sent).await;
    let (outcome, core) = step(core, Item::Gossip, &verify).await;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    assert_eq!(core.head(), head_of(&block, PayloadStatus::Empty));
    assert!(core.execution_statuses().status(&hash(n)).is_none());
    assert!(core.execution_statuses().status(&parent).is_none());
    assert!(!is_optimistic(&core, hash(n)));
    assert!(!is_optimistic(&core, parent));
    assert!(!core.execution_statuses().el_contradiction());
    assert!(!sink.halted());
    assert!(
        el.new_payloads().is_empty(),
        "an EMPTY head sends no newPayload"
    );
    assert!(
        sink.sent()
            .iter()
            .all(|args| args.head_block_hash == parent),
        "the forkchoiceUpdated head stays the EMPTY hash"
    );
    assert!(
        sink.take_fcu().is_none(),
        "the forkchoiceUpdated answer was applied"
    );
    assert_fcu_hashes(&core, &el, &sink, parent).await;
}

/// VALID on an EMPTY head leaves that head EMPTY.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn valid_empty_head() {
    empty_head_keeps(0xa1, Reply::Valid).await;
}

/// INVALID on an EMPTY head leaves that head EMPTY.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_empty_head() {
    empty_head_keeps(
        0xa2,
        Reply::Invalid {
            lvh: Some(hash(0xee).0),
        },
    )
    .await;
}

/// SYNCING on an EMPTY head leaves that head EMPTY and does not mark a payload optimistic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn syncing_empty_head() {
    empty_head_keeps(0xa3, Reply::Syncing).await;
}

/// ACCEPTED on an EMPTY head leaves that head EMPTY and does not mark a payload optimistic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_empty_head() {
    empty_head_keeps(0xa4, Reply::Accepted).await;
}

/// Malformed JSON is not a verdict: the envelope is not imported and nothing is recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_not_verified() {
    let el = El::start().await;
    let f = fixture();
    let (block, post) = payload_block(&f, 0x61, 1);
    let support::Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = ready(core, &el);
    el.answer(hash(0x61), Reply::Malformed);
    let core = commit_all(core, &[&block], &verify).await;
    let before = core.head();
    let (outcome, core) = step(core, envelope(&config, &block, &post), &verify).await;
    assert!(
        !matches!(outcome, Outcome::PayloadVerified { .. }),
        "{outcome:?}"
    );
    assert!(core.execution_statuses().status(&hash(0x61)).is_none());
    assert!(!core.execution_statuses().el_contradiction());
    assert!(!is_payload_verified(core.fork_choice(), root(&block)));
    assert_eq!(core.head(), before);
}

/// VALID then INVALID for the same hash: INVALID wins, the head moves, and an alert fires.
/// The sink does not halt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contradictory_invalid_wins() {
    let el = El::start().await;
    let f = fixture();
    let (block, post) = payload_block(&f, 0x71, 1);
    let support::Fixture { core, config, .. } = f;
    let sink = Sink::to(&el);
    let verify = FakeVerify::new(Answer::Valid);
    let core = ready(core, &el).with_forkchoice_sink(sink.clone(), CUSTODY);
    el.answer(hash(0x71), Reply::Valid);
    el.mock
        .on_forkchoice_updated(hash(0x71).0, invalid_on(&post));
    let core = commit_all(core, &[&block], &verify).await;
    let (outcome, core) = step(core, envelope(&config, &block, &post), &verify).await;
    assert_eq!(
        outcome,
        Outcome::PayloadVerified {
            block_root: root(&block)
        }
    );
    assert_eq!(
        core.execution_statuses().status(&hash(0x71)),
        Some(ExecutionStatus::Valid)
    );
    let full = *sink.sent().last().unwrap();
    sink.answered(&full).await;

    let (outcome, core) = step(core, Item::Gossip, &verify).await;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    let statuses = core.execution_statuses();
    assert!(!statuses.el_contradiction());
    assert!(!sink.halted());
    assert!(statuses.invalid_won_alerts() >= 1);
    assert_eq!(statuses.status(&hash(0x71)), Some(ExecutionStatus::Invalid));
    assert!(!is_payload_verified(core.fork_choice(), root(&block)));
    assert_eq!(core.head(), head_of(&block, PayloadStatus::Empty));
    assert_eq!(
        sink.sent().last().unwrap().head_block_hash,
        parent_hash(&block)
    );
}

/// An INVALID that names a finalized payload changes no fork-choice state and raises a critical
/// alert. The sink still halts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finalized_never_invalidated() {
    let el = El::start().await;
    let f = fixture();
    let (p, p_post) = payload_block(&f, 0x31, 1);
    let (c, c_post) = full_child(&f, &p, &p_post, 0x32);
    let support::Fixture { core, config, .. } = f;
    let sink = Sink::to(&el);
    let verify = FakeVerify::new(Answer::Valid);
    let core = ready(core, &el).with_forkchoice_sink(sink.clone(), CUSTODY);
    el.answer(hash(0x31), Reply::Syncing);
    let core = commit_all(core, &[&p], &verify).await;
    let (outcome, core) = step(core, envelope(&config, &p, &p_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::PayloadVerified { .. }),
        "{outcome:?}"
    );
    let core = commit_all(core, &[&c], &verify).await;
    let finalized = consensus_types::gloas::Checkpoint {
        epoch: 1,
        root: root(&c),
    };
    let core = core.with_fork_choice(|store| set_finalized_checkpoint(store, finalized));
    let before_head = core.head();
    let before_payload = is_payload_verified(core.fork_choice(), root(&p));
    let before_store = core.fork_choice().clone();
    el.answer(hash(0x32), invalid_on(&p_post));
    let (outcome, core) = step(core, envelope(&config, &c, &c_post), &verify).await;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    let statuses = core.execution_statuses();
    assert!(statuses.el_contradiction());
    assert!(statuses.critical_finality_alerts() >= 1);
    assert_ne!(
        statuses.status(&hash(0x31)),
        Some(ExecutionStatus::Invalid),
        "the finalized payload must not become Invalid"
    );
    assert!(sink.halted());
    assert_eq!(core.head(), before_head);
    assert_eq!(
        is_payload_verified(core.fork_choice(), root(&p)),
        before_payload
    );
    assert_eq!(core.fork_choice(), &before_store);
}

/// After an INVALID, the mock EL receives a forkchoiceUpdated whose head hash is the EMPTY
/// head hash, the bid `parent_block_hash`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fcu_resent_after_invalidation() {
    let t = import_answered(0x31, Reply::Syncing, invalid_on).await;
    let parent = parent_hash(&t.block);
    let (outcome, core) = step(t.core, Item::Gossip, &t.verify).await;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    assert_eq!(core.head(), head_of(&t.block, PayloadStatus::Empty));
    assert_eq!(t.sink.sent().last().unwrap().head_block_hash, parent);
    el_sees_head(&t.el, parent).await;
    tokio::time::sleep(QUIET).await;
}

/// `a (0x41, Valid) -> b (0x42, Valid, justified) -> c (0x43)`. newPayload of `c` is INVALID
/// with a `latestValidHash` that is not an ancestor. Only `c` drops. `a` and `b` stay verified,
/// the head stays off `(b, Empty)`, and the justified block does not build on an invalid payload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_lvh_keeps_the_justified_ancestor() {
    let el = El::start().await;
    let f = fixture();
    let (a, a_post) = payload_block(&f, 0x41, 1);
    let (b, b_post) = full_child(&f, &a, &a_post, 0x42);
    let (c, c_post) = full_child_at(&f.config, &b, &b_post, 3, 0x43);
    let support::Fixture { core, config, .. } = f;
    let sink = Sink::to(&el);
    let verify = FakeVerify::new(Answer::Valid);
    let core = ready(core, &el).with_forkchoice_sink(sink.clone(), CUSTODY);
    for n in [0x41, 0x42] {
        el.answer(hash(n), Reply::Valid);
    }
    let core = commit_all(core, &[&a], &verify).await;
    let (outcome, core) = step(core, envelope(&config, &a, &a_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::PayloadVerified { .. }),
        "{outcome:?}"
    );
    let core = commit_all(core, &[&b], &verify).await;
    let (outcome, core) = step(core, envelope(&config, &b, &b_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::PayloadVerified { .. }),
        "{outcome:?}"
    );
    // Epoch 0: a later epoch with the wall clock past it makes every node non-viable, and
    // `get_head` then returns the justified block's EMPTY node before the verdict.
    let justified = Checkpoint {
        epoch: 0,
        root: root(&b),
    };
    let core = core.with_fork_choice(|store| set_justified_checkpoint(store, justified));
    let core = commit_all(core, &[&c], &verify).await;
    let head_before = core.head();
    assert_ne!(
        head_before,
        head_of(&b, PayloadStatus::Empty),
        "before the verdict the head still builds on b's FULL node: {head_before:?}"
    );
    el.answer(
        hash(0x43),
        Reply::Invalid {
            lvh: Some(hash(0x99).0),
        },
    );
    let (outcome, core) = step(core, envelope(&config, &c, &c_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::InvalidEnvelope(_)),
        "{outcome:?}"
    );
    let statuses = core.execution_statuses();
    assert!(!statuses.el_contradiction());
    assert!(!sink.halted());
    assert_eq!(statuses.status(&hash(0x41)), Some(ExecutionStatus::Valid));
    assert_eq!(statuses.status(&hash(0x42)), Some(ExecutionStatus::Valid));
    assert_eq!(statuses.status(&hash(0x43)), Some(ExecutionStatus::Invalid));
    let store = core.fork_choice();
    assert!(is_payload_verified(store, root(&a)), "a stays verified");
    assert!(is_payload_verified(store, root(&b)), "b stays verified");
    assert!(!is_payload_verified(store, root(&c)), "only c drops");
    assert_eq!(
        core.head(),
        head_before,
        "an unknown latestValidHash must not move the head off b's FULL"
    );
    assert_ne!(core.head(), head_of(&b, PayloadStatus::Empty));
    let finalized = store.finalized_checkpoint().root;
    assert!(
        !is_justified_on_invalid_payload(store, finalized, |_| false),
        "the justified payload stays in the store"
    );
}

/// The public walk stops at the finalized checkpoint. An unknown hash and the zero hash remove
/// only the payload the call names, not the finalized payload or a block before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_or_zero_lvh_stops_at_finality() {
    let el = El::start().await;
    let f = fixture();
    let (a, a_post) = payload_block(&f, 0x41, 1);
    let (b, b_post) = full_child(&f, &a, &a_post, 0x42);
    let (c, c_post) = full_child_at(&f.config, &b, &b_post, 3, 0x43);
    let support::Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let mut core = ready(core, &el);
    for n in [0x41, 0x42, 0x43] {
        el.answer(hash(n), Reply::Syncing);
    }
    core = commit_all(core, &[&a], &verify).await;
    let (outcome, next) = step(core, envelope(&config, &a, &a_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::PayloadVerified { .. }),
        "{outcome:?}"
    );
    core = commit_all(next, &[&b], &verify).await;
    let (outcome, next) = step(core, envelope(&config, &b, &b_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::PayloadVerified { .. }),
        "{outcome:?}"
    );
    core = commit_all(next, &[&c], &verify).await;
    let (outcome, next) = step(core, envelope(&config, &c, &c_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::PayloadVerified { .. }),
        "{outcome:?}"
    );
    let finalized = Checkpoint {
        epoch: 1,
        root: root(&b),
    };
    core = next.with_fork_choice(|store| set_finalized_checkpoint(store, finalized));
    for lvh in [hash(0x99), Hash32::ZERO] {
        core = core.with_fork_choice(|store| {
            mark_payload_verified(store, root(&a));
            mark_payload_verified(store, root(&b));
            mark_payload_verified(store, root(&c));
            invalidate_after_latest_valid_hash(store, root(&c), Some(lvh));
        });
        let store = core.fork_choice();
        assert!(is_payload_verified(store, root(&a)), "a stays for {lvh:?}");
        assert!(
            is_payload_verified(store, root(&b)),
            "the finalized payload stays for {lvh:?}"
        );
        assert!(
            !is_payload_verified(store, root(&c)),
            "only c drops for {lvh:?}"
        );
    }
}
