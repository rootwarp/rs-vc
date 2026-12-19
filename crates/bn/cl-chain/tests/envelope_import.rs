//! Envelope import through the chain core, the execution status table of the core, and the
//! block import checks that read it, against a mock EL.
//!
//! The mock EL behind an in-process cl-engine, the steps of a test and the blocks whose
//! envelopes verify are those of `support/el.rs` (see its docs). A fake cl-verify gives the
//! VerifyBls verdicts.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::core::{queue, BadEnvelope, ChainCore, Head, Outcome, MAX_PARKED_AGE_SLOTS};
use cl_chain::engine::client::{
    EngineSeq, NewPayload, NewPayloadClient, NewPayloadFuture, NewPayloadMetrics,
};
use cl_chain::engine::verdict::{ElVerdict, ExecutionStatus};
use cl_chain::gossip::Dispatch;
use consensus_types::gloas::{ExecutionPayloadBid, ExecutionPayloadEnvelope};
use consensus_types::primitives::Root;
use consensus_types::Minimal;
use el::{
    block_item, commit_all, empty_child, envelope, freeze, full_child, full_child_at, hash,
    invalid_on, payload_block, ready, root, step, within_wall, Block, Data, El, Item, State,
    WALL_LIMIT,
};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{PayloadType, Verdict as Wire};
use ethswarm_proto::verify::KeyNamespace;
use fork_choice::{DataAvailability, DataAvailabilityCheck};
use network_config::ChainConfig;
use ssz::Encode;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::{clock_at, envelope_of, fixture, Answer, FakeVerify, Fixture, SetClock, QUEUE};
use testkit::mock_el::Reply;
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::time::Instant;

/// What a test can read of the core state, for the roots of `roots`.
#[derive(Debug, PartialEq)]
struct Observed {
    head: Head,
    pre_states: usize,
    /// For each root: a pre-state, committed, payload verified, a kept refusal.
    roots: Vec<(Root, bool, bool, bool, bool)>,
}

fn observe(core: &ChainCore<Minimal>, roots: &[Root]) -> Observed {
    Observed {
        head: core.head(),
        pre_states: core.pre_states(),
        roots: roots
            .iter()
            .map(|r| {
                (
                    *r,
                    core.state(r).is_some(),
                    core.is_committed(r),
                    core.payload_verified(r),
                    core.is_refused(r),
                )
            })
            .collect(),
    }
}

// ---------------------------------------------------------------------------------------------
// Envelope import.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_valid_answer_verifies_the_payload_and_a_block_on_it_commits() {
    let el = El::start().await;
    let f = fixture();
    let (p, post) = payload_block(&f, 0x31, 1);
    let (c, _) = full_child(&f, &p, &post, 0x32);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(ready(core, &el), &[&p], &verify).await;
    // Its payload is not verified yet: a block on it is IGNORE, before cl-verify.
    let calls = verify.calls().len();
    let (outcome, core) = step(core, Item::Block(Box::new(c.clone())), &verify).await;
    let unverified = Outcome::ParentPayloadUnverified {
        parent_root: root(&p),
        parent_slot: 1,
    };
    assert_eq!(outcome, unverified);
    assert_eq!(verify.calls().len(), calls, "no VerifyBls call");

    let (outcome, core) = step(core, envelope(&config, &p, &post), &verify).await;
    assert_eq!(
        outcome,
        Outcome::PayloadVerified {
            block_root: root(&p)
        }
    );
    assert!(core.payload_verified(&root(&p)));
    assert_eq!(
        core.execution_statuses().status(&hash(0x31)),
        Some(ExecutionStatus::Valid)
    );
    assert_eq!(el.new_payloads(), vec![hash(0x31)]);
    let calls_now = verify.calls();
    assert_eq!(
        calls_now.len(),
        calls + 1,
        "the envelope signature goes to cl-verify in one call"
    );
    let signer = &calls_now[calls][0].signers[0];
    assert_eq!(signer.namespace, KeyNamespace::Validator as i32);
    assert_eq!(
        signer.validator_index, p.message.proposer_index,
        "a self-build envelope is signed by the proposer of its block"
    );

    let (outcome, core) = step(core, Item::Block(Box::new(c.clone())), &verify).await;
    assert_eq!(
        outcome,
        Outcome::Committed {
            block_root: root(&c),
            state_root: c.message.state_root
        }
    );
    // The same envelope again: nothing changes, with no VerifyBls call and no newPayload.
    let calls = verify.calls().len();
    let (outcome, _) = step(core, envelope(&config, &p, &post), &verify).await;
    let block_root = root(&p);
    assert_eq!(outcome, Outcome::AlreadyImported { block_root });
    assert_eq!(verify.calls().len(), calls);
    assert_eq!(el.new_payloads().len(), 1);
}

/// An INVALID answer with a `latestValidHash` rejects the envelope and records its payload
/// `Invalid`. A block whose bid builds on that payload is then IGNORE before cl-verify, and the
/// core keeps no refusal of it. `on_block` has no rule for the `block_hash` of the bid, so a
/// sibling that claims the same payload commits, and only its payload is never verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invalid_answer_rejects_the_envelope_and_refuses_blocks_that_build_on_its_payload() {
    let el = El::start().await;
    let f = fixture();
    let (p, post) = payload_block(&f, 0x41, 1);
    // A sibling that claims the same payload, and a block on the anchor whose bid builds on it.
    let (claims, _) = payload_block(&f, 0x41, 2);
    let mut builds_on = f.block.clone();
    builds_on
        .message
        .body
        .signed_execution_payload_bid
        .message
        .parent_block_hash = hash(0x41);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(ready(core, &el), &[&p], &verify).await;
    el.answer(hash(0x41), invalid_on(&post));
    let roots = [root(&p), root(&claims), root(&builds_on)];
    let before = observe(&core, &roots);

    let (outcome, core) = step(core, envelope(&config, &p, &post), &verify).await;
    assert!(
        matches!(outcome, Outcome::InvalidEnvelope(_)),
        "{outcome:?}"
    );
    assert_eq!(el.new_payloads(), vec![hash(0x41)]);
    let statuses = core.execution_statuses();
    assert_eq!(statuses.status(&hash(0x41)), Some(ExecutionStatus::Invalid));
    assert!(!statuses.el_contradiction());
    assert_eq!(
        observe(&core, &roots),
        before,
        "a REJECT changes no core state"
    );

    let calls = verify.calls().len();
    let (outcome, core) = step(core, block_item(&builds_on), &verify).await;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    assert_eq!(verify.calls().len(), calls, "no VerifyBls call");
    assert_eq!(
        observe(&core, &roots),
        before,
        "nothing kept, nothing committed"
    );

    let core = commit_all(core, &[&claims], &verify).await;
    assert!(!core.payload_verified(&root(&claims)));
}

/// `on_block` asks only for the payload that a block builds on. So a block whose own bid names a
/// payload that the EL found INVALID commits, and so does a block on its EMPTY node. Its payload is
/// never verified: the EL refuses its envelope, and a block on its FULL node is IGNORE.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_whose_own_bid_names_an_invalid_payload_commits_and_stays_empty() {
    let el = El::start().await;
    let f = fixture();
    let (a, a_post) = payload_block(&f, 0x41, 1);
    let (c, c_post) = empty_child(&f.config, &a, &a_post, 3, 0x41);
    let (on_empty, _) = empty_child(&f.config, &c, &c_post, 4, 0x43);
    let (on_full, _) = full_child_at(&f.config, &c, &c_post, 4, 0x44);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(ready(core, &el), &[&a], &verify).await;
    el.answer(hash(0x41), invalid_on(&a_post));
    let (outcome, core) = step(core, envelope(&config, &a, &a_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::InvalidEnvelope(_)),
        "{outcome:?}"
    );

    let core = commit_all(core, &[&c], &verify).await;
    let (outcome, core) = step(core, envelope(&config, &c, &c_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::InvalidEnvelope(_)),
        "{outcome:?}"
    );
    assert!(!core.payload_verified(&root(&c)));
    let (outcome, core) = step(core, block_item(&on_full), &verify).await;
    assert_eq!(
        outcome,
        Outcome::ParentPayloadUnverified {
            parent_root: root(&c),
            parent_slot: 3
        }
    );

    let core = commit_all(core, &[&on_empty], &verify).await;
    assert_eq!(core.head().block_root, root(&on_empty));
    assert!(!core.execution_statuses().el_contradiction());
}

/// SYNCING imports the payload optimistically: the table permits it. The same answer for a
/// payload whose execution parent the EL has found INVALID since is refused by the table: REJECT, as
/// no envelope of that block is valid, and the payload is not verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_syncing_answer_is_optimistic_and_not_permitted_on_an_invalid_parent() {
    let el = El::start().await;
    let f = fixture();
    let (p, post) = payload_block(&f, 0x51, 1);
    let (sibling, sibling_post) = payload_block(&f, 0x51, 2);
    let (c, c_post) = full_child(&f, &p, &post, 0x52);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(ready(core, &el), &[&p, &sibling], &verify).await;

    el.answer(hash(0x51), Reply::Syncing);
    let (outcome, core) = step(core, envelope(&config, &p, &post), &verify).await;
    assert_eq!(
        outcome,
        Outcome::PayloadVerified {
            block_root: root(&p)
        }
    );
    assert_eq!(
        core.execution_statuses().status(&hash(0x51)),
        Some(ExecutionStatus::Optimistic)
    );
    let core = commit_all(core, &[&c], &verify).await;

    // The EL finds that payload INVALID, through the envelope of the sibling.
    el.answer(hash(0x51), invalid_on(&sibling_post));
    let (outcome, core) = step(core, envelope(&config, &sibling, &sibling_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::InvalidEnvelope(_)),
        "{outcome:?}"
    );
    assert_eq!(
        core.execution_statuses().status(&hash(0x51)),
        Some(ExecutionStatus::Invalid)
    );

    el.answer(hash(0x52), Reply::Syncing);
    let roots = [root(&p), root(&sibling), root(&c)];
    let before = observe(&core, &roots);
    let (outcome, core) = step(core, envelope(&config, &c, &c_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::InvalidEnvelope(BadEnvelope::Payload(_))),
        "{outcome:?}"
    );
    assert_eq!(el.new_payloads(), vec![hash(0x51), hash(0x51), hash(0x52)]);
    let statuses = core.execution_statuses();
    assert_eq!(
        statuses.status(&hash(0x52)),
        Some(ExecutionStatus::Invalid),
        "a payload on an INVALID parent is INVALID"
    );
    assert!(!statuses.el_contradiction());
    assert!(!core.payload_verified(&root(&c)));
    assert_eq!(observe(&core, &roots), before);
}

/// A payload verified on SYNCING stays as the table has it when its envelope comes again: that
/// envelope is IGNORE, with no VerifyBls call and no newPayload, also when the EL would now
/// answer VALID. Its status changes only through a later verdict on a descendant or a later
/// fork-choice update.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_optimistic_payload_is_not_checked_again_by_its_envelope() {
    let el = El::start().await;
    let f = fixture();
    let (p, post) = payload_block(&f, 0x56, 1);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(ready(core, &el), &[&p], &verify).await;
    el.answer(hash(0x56), Reply::Syncing);
    let (outcome, core) = step(core, envelope(&config, &p, &post), &verify).await;
    assert_eq!(
        outcome,
        Outcome::PayloadVerified {
            block_root: root(&p)
        }
    );
    assert_eq!(
        core.execution_statuses().status(&hash(0x56)),
        Some(ExecutionStatus::Optimistic)
    );

    el.answer(hash(0x56), Reply::Valid);
    let roots = [root(&p)];
    let before = observe(&core, &roots);
    let calls = verify.calls().len();
    let (outcome, core) = step(core, envelope(&config, &p, &post), &verify).await;
    let block_root = root(&p);
    assert_eq!(outcome, Outcome::AlreadyImported { block_root });
    assert_eq!(verify.calls().len(), calls, "no VerifyBls call");
    assert_eq!(el.new_payloads(), vec![hash(0x56)], "no second newPayload");
    let statuses = core.execution_statuses();
    assert_eq!(
        statuses.status(&hash(0x56)),
        Some(ExecutionStatus::Optimistic)
    );
    assert!(!statuses.el_contradiction());
    assert_eq!(observe(&core, &roots), before);
}

/// INVALID with a `null` `latestValidHash` is the Engine API's answer to a payload that does not
/// hash to the `block_hash` that it claims. A tampered envelope can keep the claimed hash and each
/// field that the bid binds, and change one that it does not. That answer refuses that envelope
/// only: the table records no status for the hash and no EL contradiction, and the core state
/// does not change. The honest envelope of the block then imports on VALID, and a block on its
/// FULL payload commits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tampered_envelope_answered_invalid_with_null_leaves_the_honest_payload_importable() {
    let el = El::start().await;
    let f = fixture();
    let (p, post) = payload_block(&f, 0xc1, 1);
    let (c, _) = full_child(&f, &p, &post, 0xc2);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(ready(core, &el), &[&p], &verify).await;
    let honest = envelope_of(&p, &post, &config);
    let mut tampered = honest.clone();
    tampered.message.payload.extra_data = vec![0xee; 4].try_into().unwrap();
    tampered.message.payload.gas_used = 21_000;
    assert_eq!(tampered.message.payload.block_hash, hash(0xc1));
    assert_ne!(tampered, honest);

    el.answer(hash(0xc1), Reply::Invalid { lvh: None });
    let roots = [root(&p), root(&c)];
    let before = observe(&core, &roots);
    let (outcome, core) = step(core, Item::Envelope(Box::new(tampered)), &verify).await;
    assert!(
        matches!(outcome, Outcome::InvalidEnvelope(_) | Outcome::Ignored(_)),
        "{outcome:?}"
    );
    assert_eq!(
        el.new_payloads(),
        vec![hash(0xc1)],
        "the tampered payload passes the bid checks and reaches the EL"
    );
    let statuses = core.execution_statuses();
    assert_eq!(statuses.status(&hash(0xc1)), None, "no status for the hash");
    assert!(!statuses.el_contradiction());
    assert_eq!(observe(&core, &roots), before, "no core state changes");

    el.answer(hash(0xc1), Reply::Valid);
    let (outcome, core) = step(core, Item::Envelope(Box::new(honest)), &verify).await;
    assert_eq!(
        outcome,
        Outcome::PayloadVerified {
            block_root: root(&p)
        }
    );
    assert_eq!(el.new_payloads(), vec![hash(0xc1), hash(0xc1)]);
    let statuses = core.execution_statuses();
    assert_eq!(statuses.status(&hash(0xc1)), Some(ExecutionStatus::Valid));
    assert!(!statuses.el_contradiction());
    assert!(core.payload_verified(&root(&p)));

    commit_all(core, &[&c], &verify).await;
}

/// No verdict is IGNORE and records nothing: no cl-engine at the socket, an EL that drops the
/// call, and an EL that answers after the engine wait of the core.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_answer_in_time_is_ignored_and_records_nothing() {
    let el = El::start().await;
    let late = El::start().await;
    let f = fixture();
    let blocks: Vec<(Block, State)> = (1..=3).map(|i| payload_block(&f, 0x60 + i, i)).collect();
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let refs: Vec<&Block> = blocks.iter().map(|(block, _)| block).collect();
    let core = commit_all(ready(core, &el), &refs, &verify).await;
    let roots: Vec<Root> = refs.iter().map(|block| root(block)).collect();
    let before = observe(&core, &roots);
    let wait = Duration::from_millis(500);
    let nowhere = tempfile::tempdir().unwrap();
    let nobody = NewPayloadClient::new(
        nowhere.path().join("engine.sock"),
        ipc::testkit::own_cred().uid(),
        EngineSeq::new(ipc::testkit::fixture::v1_link()),
        NewPayloadMetrics::default(),
    );
    el.answer(hash(0x62), Reply::Drop);
    late.answer(hash(0x63), Reply::Delay(Duration::from_secs(30)));
    let engines = [nobody, el.client(), late.client()];
    let mut core = core.with_engine_timeout(wait);
    for ((block, post), engine) in blocks.iter().zip(engines) {
        let hash = block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .block_hash;
        let started = std::time::Instant::now();
        let (outcome, next) = step(
            core.with_engine(engine),
            envelope(&config, block, post),
            &verify,
        )
        .await;
        assert!(
            matches!(outcome, Outcome::Ignored(_)),
            "{hash}: {outcome:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{hash}: the engine wait of the core bounds the call"
        );
        assert_eq!(next.execution_statuses().status(&hash), None, "{hash}");
        assert_eq!(observe(&next, &roots), before, "{hash}");
        core = next;
    }
    assert!(el.new_payloads().contains(&hash(0x62)));
    assert_eq!(late.new_payloads(), vec![hash(0x63)]);
}

/// How long the EL holds the newPayload that keeps cl-engine busy below: past the 1.5 s that
/// the core's newPayload may wait in cl-engine's queue.
const BUSY_EL: Duration = Duration::from_secs(3);

/// cl-engine is busy with a newPayload that the EL holds for [`BUSY_EL`]. The core's newPayload
/// for an envelope waits behind it. Its client waits 8 s, and the EL may take 6 s, so cl-engine
/// may send it for 1.5 s only. Then cl-engine answers `TIMEOUT` unsent, before the call ahead is
/// done. The envelope is IGNORE: it is not imported, records nothing and changes nothing, and
/// the EL never saw it. Sent again once cl-engine is free, the same envelope imports.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsent_timeout_from_a_busy_cl_engine_leaves_the_envelope_to_import_later() {
    let el = El::start().await;
    let f = fixture();
    let (p, post) = payload_block(&f, 0x68, 1);
    // Not committed: only its newPayload keeps cl-engine busy.
    let (busy, busy_post) = payload_block(&f, 0x69, 2);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(ready(core, &el), &[&p], &verify).await;
    let roots = [root(&p)];
    let before = observe(&core, &roots);

    el.answer(hash(0x69), Reply::Delay(BUSY_EL));
    let busy_client = el.client();
    let busy_envelope = envelope_of(&busy, &busy_post, &config);
    let busy_call = tokio::spawn(async move {
        busy_client
            .new_payload(
                &busy_envelope.message,
                &busy_post.latest_execution_payload_bid,
            )
            .await
    });
    let wall = std::time::Instant::now();
    while el.new_payloads().is_empty() {
        assert!(
            wall.elapsed() < WALL_LIMIT,
            "the busy call never reached the EL"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let started = std::time::Instant::now();
    let (outcome, core) = step(core, envelope(&config, &p, &post), &verify).await;
    let took = started.elapsed();
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    assert!(
        took < BUSY_EL,
        "answered only after the call ahead: {took:?}"
    );
    assert_eq!(
        el.new_payloads(),
        vec![hash(0x69)],
        "the envelope's newPayload reached the EL"
    );
    let statuses = core.execution_statuses();
    assert_eq!(statuses.status(&hash(0x68)), None);
    assert!(!statuses.el_contradiction());
    assert_eq!(observe(&core, &roots), before);

    assert_eq!(busy_call.await.unwrap(), ElVerdict::Valid);
    let (outcome, core) = step(core, envelope(&config, &p, &post), &verify).await;
    assert_eq!(
        outcome,
        Outcome::PayloadVerified {
            block_root: root(&p)
        }
    );
    assert!(core.payload_verified(&root(&p)));
    assert_eq!(el.new_payloads(), vec![hash(0x69), hash(0x68)]);
}

/// An unsent `TIMEOUT` is refused also for a payload that the table already has `Valid`. Two
/// committed siblings carry the same payload. The envelope of the first imports on VALID. The
/// newPayload of the second then waits behind a call that the EL holds for [`BUSY_EL`], and
/// cl-engine answers it `TIMEOUT` unsent. That envelope is IGNORE: its block's payload is not
/// verified, the table keeps `Valid` and no EL contradiction, and the EL never saw the call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsent_timeout_is_refused_for_a_payload_the_table_has_valid() {
    let el = El::start().await;
    let f = fixture();
    let (first, first_post) = payload_block(&f, 0x6a, 1);
    let (second, second_post) = payload_block(&f, 0x6a, 2);
    let (busy, busy_post) = payload_block(&f, 0x6b, 3);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(ready(core, &el), &[&first, &second], &verify).await;
    let (outcome, core) = step(core, envelope(&config, &first, &first_post), &verify).await;
    assert_eq!(
        outcome,
        Outcome::PayloadVerified {
            block_root: root(&first)
        }
    );
    assert_eq!(
        core.execution_statuses().status(&hash(0x6a)),
        Some(ExecutionStatus::Valid)
    );
    let roots = [root(&first), root(&second)];
    let before = observe(&core, &roots);

    el.answer(hash(0x6b), Reply::Delay(BUSY_EL));
    let busy_client = el.client();
    let busy_envelope = envelope_of(&busy, &busy_post, &config);
    let busy_call = tokio::spawn(async move {
        busy_client
            .new_payload(
                &busy_envelope.message,
                &busy_post.latest_execution_payload_bid,
            )
            .await
    });
    let wall = std::time::Instant::now();
    while el.new_payloads().len() < 2 {
        assert!(
            wall.elapsed() < WALL_LIMIT,
            "the busy call never reached the EL"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let started = std::time::Instant::now();
    let (outcome, core) = step(core, envelope(&config, &second, &second_post), &verify).await;
    let took = started.elapsed();
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    assert!(
        took < BUSY_EL,
        "answered only after the call ahead: {took:?}"
    );
    assert_eq!(
        el.new_payloads(),
        vec![hash(0x6a), hash(0x6b)],
        "the second envelope's newPayload reached the EL"
    );
    let statuses = core.execution_statuses();
    assert_eq!(statuses.status(&hash(0x6a)), Some(ExecutionStatus::Valid));
    assert!(!statuses.el_contradiction());
    assert!(!core.payload_verified(&root(&second)));
    assert_eq!(observe(&core, &roots), before);
    assert_eq!(busy_call.await.unwrap(), ElVerdict::Valid);
}

/// The engine wait of a core that keeps the default, as a number: 8 s, the newPayload client's
/// wait for one call.
const DEFAULT_WAIT: Duration = Duration::from_secs(8);

/// How a slow newPayload call goes, on the Tokio clock, from its start.
#[derive(Clone, Copy, Debug)]
enum Slow {
    /// It never answers.
    Stall,
    /// VALID after this wait.
    ValidAfter(Duration),
    /// A connection that takes `connect`, then VALID `answer` after it.
    ConnectThenValid { connect: Duration, answer: Duration },
}

/// A newPayload call that is slow as `slow` says, and sends the time it started on `started`.
struct SlowEngine {
    slow: Slow,
    started: mpsc::UnboundedSender<Instant>,
}

impl NewPayload<Minimal> for SlowEngine {
    fn new_payload<'a>(
        &'a self,
        _: &'a ExecutionPayloadEnvelope<Minimal>,
        _: &'a ExecutionPayloadBid<Minimal>,
    ) -> NewPayloadFuture<'a> {
        Box::pin(async move {
            let _ = self.started.send(Instant::now());
            match self.slow {
                Slow::Stall => std::future::pending().await,
                Slow::ValidAfter(wait) => tokio::time::sleep(wait).await,
                Slow::ConnectThenValid { connect, answer } => {
                    tokio::time::sleep(connect).await;
                    tokio::time::sleep(answer).await;
                }
            }
            ElVerdict::Valid
        })
    }
}

/// A core that keeps the default engine wait, and a newPayload call that never answers,
/// answers VALID 1 ms after that wait, takes 5 s to connect and 5 s more to answer VALID (each
/// wait under 8 s, both over it), or answers VALID 1 ms before that wait. On the frozen paused
/// clock the call runs off the writer thread: the item queued behind the envelope is served at
/// once, while the call is out. The call keeps its whole wait. Its envelope has no answer 1 ms
/// before 8 s, and at 8 s it is IGNORE and records nothing. A VALID 1 ms before 8 s imports. A
/// core that waits for the call on its own thread serves nothing while it is out, and fails this
/// test. So does a call cut off before 8 s.
#[tokio::test(start_paused = true)]
async fn a_slow_new_payload_runs_off_the_writer_for_the_default_engine_wait() {
    let f = fixture();
    let (p, post) = payload_block(&f, 0x66, 1);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    // No `with_engine_timeout`: the core keeps its default wait.
    let core = core.with_data_availability(Data(DataAvailability::Available));
    let mut core = commit_all(core, &[&p], &verify).await;
    let roots = [root(&p)];
    let before = observe(&core, &roots);
    let ms = Duration::from_millis;
    // The last one imports: the payload is then verified, and its envelope again is IGNORE.
    let slow = [
        (Slow::Stall, false),
        (Slow::ValidAfter(DEFAULT_WAIT + ms(1)), false),
        (
            Slow::ConnectThenValid {
                connect: ms(5000),
                answer: ms(5000),
            },
            false,
        ),
        (Slow::ValidAfter(DEFAULT_WAIT - ms(1)), true),
    ];
    for (slow, imports) in slow {
        let (started_tx, mut started) = mpsc::unbounded_channel();
        let engine = SlowEngine {
            slow,
            started: started_tx,
        };
        let frozen = freeze();
        let (sender, queue) = queue::<Minimal>(QUEUE);
        let mut reply = sender.envelope(envelope_of(&p, &post, &config)).unwrap();
        let mut next = sender.gossip().unwrap();
        let writer = core
            .with_engine(engine)
            .spawn(queue, Arc::clone(&verify), Handle::current())
            .unwrap();
        let Some(Some(start)) = within_wall(started.recv(), WALL_LIMIT).await else {
            panic!(
                "{slow:?}: the envelope must reach the newPayload call: {:?}",
                reply.try_recv()
            );
        };
        within_wall(&mut next, WALL_LIMIT)
            .await
            .unwrap_or_else(|| panic!("{slow:?}: the writer serves nothing while the call is out"))
            .expect("the core answers");
        assert_eq!(start.elapsed(), Duration::ZERO, "{slow:?}: served at once");

        tokio::time::advance(DEFAULT_WAIT - ms(1)).await;
        let late = within_wall(&mut reply, if imports { WALL_LIMIT } else { ms(50) }).await;
        if imports {
            let served = late
                .unwrap_or_else(|| panic!("{slow:?}: the VALID before 8 s does not apply"))
                .expect("the core answers");
            assert_eq!(
                served.outcome,
                Outcome::PayloadVerified {
                    block_root: root(&p)
                },
                "{slow:?}"
            );
        } else {
            assert!(
                late.is_none(),
                "{slow:?}: an answer before the engine wait is over"
            );
            tokio::time::advance(ms(1)).await;
            let served = within_wall(&mut reply, WALL_LIMIT)
                .await
                .unwrap_or_else(|| panic!("{slow:?}: no answer at 8 s: the call waits longer"))
                .expect("the core answers");
            assert!(
                matches!(served.outcome, Outcome::Ignored(_)),
                "{slow:?}: {:?}",
                served.outcome
            );
            assert_eq!(start.elapsed(), DEFAULT_WAIT, "{slow:?}");
        }

        drop(sender);
        core = tokio::task::spawn_blocking(move || writer.join().unwrap())
            .await
            .unwrap();
        drop(frozen);
        let statuses = core.execution_statuses();
        assert!(!statuses.el_contradiction(), "{slow:?}");
        if imports {
            assert_eq!(
                statuses.status(&hash(0x66)),
                Some(ExecutionStatus::Valid),
                "{slow:?}"
            );
            assert!(core.payload_verified(&root(&p)), "{slow:?}");
        } else {
            assert_eq!(statuses.status(&hash(0x66)), None, "{slow:?}");
            assert_eq!(observe(&core, &roots), before, "{slow:?}");
        }
    }
}

/// The checks before cl-verify and the EL: a core with no data availability check, a core with
/// no engine, and an envelope whose block is not committed are IGNORE. Data that is not
/// available, once the check and the engine are set, is IGNORE too and is not parked. None of
/// them makes a VerifyBls call or a newPayload call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_envelope_without_its_block_its_data_or_an_engine_is_ignored_before_cl_verify() {
    let el = El::start().await;
    let f = fixture();
    let (p, post) = payload_block(&f, 0x81, 1);
    let (unknown, unknown_post) = payload_block(&f, 0x82, 2);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    // No data availability check and no engine.
    let core = commit_all(core, &[&p], &verify).await;
    let calls = verify.calls().len();
    let roots = [root(&p), root(&unknown)];
    let before = observe(&core, &roots);

    let (outcome, core) = step(core, envelope(&config, &p, &post), &verify).await;
    assert!(
        matches!(outcome, Outcome::Ignored(_)),
        "no check: {outcome:?}"
    );
    let core = core.with_data_availability(Data(DataAvailability::Available));
    let (outcome, core) = step(core, envelope(&config, &p, &post), &verify).await;
    assert!(
        matches!(outcome, Outcome::Ignored(_)),
        "no engine: {outcome:?}"
    );
    let core = core
        .with_engine(el.client())
        .with_engine_timeout(el::ENGINE_TIMEOUT)
        .with_data_availability(Data(DataAvailability::Unavailable));
    let (outcome, core) = step(core, envelope(&config, &p, &post), &verify).await;
    assert!(
        matches!(outcome, Outcome::Ignored(ref why) if why.contains("not available")),
        "unavailable: {outcome:?}"
    );
    assert_eq!(core.parked_envelopes(), 0);
    let core = ready(core, &el);
    let (outcome, core) = step(core, envelope(&config, &unknown, &unknown_post), &verify).await;
    let block_root = root(&unknown);
    assert_eq!(outcome, Outcome::UnknownBlock { block_root });
    assert_eq!(verify.calls().len(), calls, "no VerifyBls call");
    assert!(el.new_payloads().is_empty(), "no newPayload");
    assert_eq!(observe(&core, &roots), before);

    let (outcome, _) = step(core, envelope(&config, &p, &post), &verify).await;
    assert_eq!(
        outcome,
        Outcome::PayloadVerified {
            block_root: root(&p)
        }
    );
}

/// A failed consensus check keeps the outcome that fork choice gives it, before the EL: a bad
/// signature and a payload that does not match the bid are REJECT, and no verdict from cl-verify
/// is IGNORE. None changes the core state, and the envelope imports after them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_envelope_is_refused_before_the_el() {
    let el = El::start().await;
    let f = fixture();
    let (p, post) = payload_block(&f, 0x91, 1);
    let Fixture { core, config, .. } = f;
    let core = commit_all(ready(core, &el), &[&p], &FakeVerify::new(Answer::Valid)).await;
    let roots = [root(&p)];
    let before = observe(&core, &roots);
    let good = envelope_of(&p, &post, &config);
    let mut gas = good.clone();
    gas.message.payload.gas_limit += 1;
    let cases = [
        (good.clone(), Answer::Invalid, true),
        (good.clone(), Answer::Never, false),
        (gas, Answer::Valid, true),
    ];
    let mut core = core.with_verify_timeout(Duration::from_millis(300));
    for (i, (envelope, answer, rejected)) in cases.into_iter().enumerate() {
        let verify = FakeVerify::new(answer);
        let (outcome, next) = step(core, Item::Envelope(Box::new(envelope)), &verify).await;
        if rejected {
            assert!(
                matches!(outcome, Outcome::InvalidEnvelope(_)),
                "case {i}: {outcome:?}"
            );
        } else {
            assert!(
                matches!(outcome, Outcome::Ignored(_)),
                "case {i}: {outcome:?}"
            );
        }
        assert_eq!(verify.calls().len(), 1, "case {i}: the envelope signature");
        assert!(el.new_payloads().is_empty(), "case {i}: no newPayload");
        assert_eq!(observe(&next, &roots), before, "case {i}");
        core = next;
    }
    let (outcome, _) = step(
        core,
        Item::Envelope(Box::new(good)),
        &FakeVerify::new(Answer::Valid),
    )
    .await;
    assert_eq!(
        outcome,
        Outcome::PayloadVerified {
            block_root: root(&p)
        }
    );
}

// ---------------------------------------------------------------------------------------------
// Fail closed on an EL contradiction.

/// A core whose EL contradicted itself, and what the tests read after it.
struct Contradicted {
    el: El,
    config: ChainConfig,
    core: ChainCore<Minimal>,
    verify: Arc<FakeVerify>,
    /// The outcome of the envelope whose answer set the contradiction.
    outcome: Outcome,
    /// The core state before that envelope.
    before: Observed,
    roots: Vec<Root>,
    /// The block of that envelope.
    refused: Block,
    /// A committed block whose payload is not verified, with its post-state.
    pending: (Block, State),
    /// A block on the FULL payload of a block whose payload is verified: not imported.
    child: Block,
}

/// Two committed siblings with the same payload hash, and a third committed block with another.
/// The EL answers INVALID to the envelope of the first, and then VALID to the same payload,
/// through the envelope of the second: it calls an INVALID payload VALID.
async fn contradicted() -> Contradicted {
    let el = El::start().await;
    let f = fixture();
    let (first, first_post) = payload_block(&f, 0x71, 1);
    let (second, second_post) = payload_block(&f, 0x71, 2);
    let pending = payload_block(&f, 0x73, 3);
    let (child, _) = full_child(&f, &first, &first_post, 0x74);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(ready(core, &el), &[&first, &second, &pending.0], &verify).await;
    el.answer(hash(0x71), invalid_on(&first_post));
    let (outcome, core) = step(core, envelope(&config, &first, &first_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::InvalidEnvelope(_)),
        "{outcome:?}"
    );
    assert!(!core.execution_statuses().el_contradiction());
    assert_eq!(
        core.execution_statuses().status(&hash(0x71)),
        Some(ExecutionStatus::Invalid)
    );
    let roots = vec![root(&first), root(&second), root(&pending.0), root(&child)];
    let before = observe(&core, &roots);
    el.answer(hash(0x71), Reply::Valid);
    let (outcome, core) = step(core, envelope(&config, &second, &second_post), &verify).await;
    Contradicted {
        el,
        config,
        core,
        verify,
        outcome,
        before,
        roots,
        refused: second,
        pending,
        child,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_answer_that_sets_the_el_contradiction_is_refused() {
    let t = contradicted().await;
    let statuses = t.core.execution_statuses();
    assert!(
        statuses.el_contradiction(),
        "the EL called an INVALID payload VALID"
    );
    assert!(
        matches!(t.outcome, Outcome::Ignored(_)),
        "the envelope must be IGNORE, neither imported nor REJECT: {:?}",
        t.outcome
    );
    assert!(
        !t.core.payload_verified(&root(&t.refused)),
        "its payload must not be verified"
    );
    assert_eq!(
        t.el.new_payloads(),
        vec![hash(0x71), hash(0x71)],
        "the EL gave that answer"
    );
    assert_eq!(
        statuses.status(&hash(0x71)),
        Some(ExecutionStatus::Invalid),
        "the table keeps the status it had"
    );
    assert_eq!(observe(&t.core, &t.roots), t.before, "nothing else changes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_the_el_contradiction_an_envelope_is_refused_with_no_new_payload_and_no_verify_bls() {
    let t = contradicted().await;
    let (block, post) = &t.pending;
    let requests = t.el.new_payloads().len();
    let calls = t.verify.calls().len();
    let (outcome, core) = step(t.core, envelope(&t.config, block, post), &t.verify).await;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    assert_eq!(
        t.el.new_payloads().len(),
        requests,
        "no newPayload request may reach the EL"
    );
    assert_eq!(t.verify.calls().len(), calls, "no VerifyBls call");
    assert!(!core.payload_verified(&root(block)));
    assert_eq!(observe(&core, &t.roots), t.before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_the_el_contradiction_a_block_is_refused_and_the_head_and_committed_roots_stay() {
    let t = contradicted().await;
    let child = root(&t.child);
    let calls = t.verify.calls().len();
    let head = t.core.head();
    let (outcome, core) = step(t.core, Item::Block(Box::new(t.child.clone())), &t.verify).await;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    assert_eq!(t.verify.calls().len(), calls, "no VerifyBls call");
    assert_eq!(core.head(), head, "the head must stay");
    assert!(
        !core.is_committed(&child),
        "the block must not be committed"
    );
    assert!(
        core.state(&child).is_none(),
        "the block must have no pre-state"
    );
    assert!(!core.is_refused(&child), "the refusal must not be kept");
    assert_eq!(observe(&core, &t.roots), t.before);
}

/// Each refused path, in turn on one core: the observable core state (the head, the pre-states,
/// the committed roots, the payload-verified roots and the kept refusals) is the same before and
/// after it. Only the table records the verdicts the EL gave.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_refused_path_leaves_the_core_state_as_it_was() {
    let el = El::start().await;
    let f = fixture();
    let (first, first_post) = payload_block(&f, 0xa1, 1);
    let (second, _) = payload_block(&f, 0xa1, 2);
    let (bad, bad_post) = payload_block(&f, 0xa3, 3);
    let (unknown, unknown_post) = payload_block(&f, 0xa5, 5);
    let (child, _) = full_child(&f, &first, &first_post, 0xa4);
    let mut builds_on_bad = f.block.clone();
    builds_on_bad
        .message
        .body
        .signed_execution_payload_bid
        .message
        .parent_block_hash = hash(0xa3);
    let Fixture { core, config, .. } = f;
    let valid = FakeVerify::new(Answer::Valid);
    let core = commit_all(ready(core, &el), &[&first, &second, &bad], &valid).await;
    let (outcome, mut core) = step(core, envelope(&config, &first, &first_post), &valid).await;
    assert_eq!(
        outcome,
        Outcome::PayloadVerified {
            block_root: root(&first)
        }
    );
    let roots = [&first, &second, &bad, &unknown, &child, &builds_on_bad].map(root);

    let steps = [
        (
            "an envelope of a block that is not committed",
            envelope(&config, &unknown, &unknown_post),
            Answer::Valid,
            None,
        ),
        (
            "an envelope with a bad signature",
            envelope(&config, &bad, &bad_post),
            Answer::Invalid,
            None,
        ),
        (
            "an envelope that the EL finds INVALID",
            envelope(&config, &bad, &bad_post),
            Answer::Valid,
            Some((hash(0xa3), invalid_on(&bad_post))),
        ),
        (
            "a block on an INVALID payload",
            Item::Block(Box::new(builds_on_bad.clone())),
            Answer::Valid,
            None,
        ),
        (
            "the answer that sets the EL contradiction",
            envelope(&config, &bad, &bad_post),
            Answer::Valid,
            Some((hash(0xa3), Reply::Valid)),
        ),
        (
            "an envelope after the EL contradiction",
            envelope(&config, &bad, &bad_post),
            Answer::Valid,
            None,
        ),
        (
            "a block after the EL contradiction",
            Item::Block(Box::new(child.clone())),
            Answer::Valid,
            None,
        ),
    ];
    for (what, item, answer, script) in steps {
        if let Some((hash, reply)) = script {
            el.answer(hash, reply);
        }
        let before = observe(&core, &roots);
        let (outcome, next) = step(core, item, &FakeVerify::new(answer)).await;
        assert!(
            matches!(
                outcome,
                Outcome::Ignored(_) | Outcome::UnknownBlock { .. } | Outcome::InvalidEnvelope(_)
            ),
            "{what}: {outcome:?}"
        );
        assert_eq!(observe(&next, &roots), before, "{what}");
        core = next;
    }
    assert!(core.execution_statuses().el_contradiction());
}

/// A data check that is available for the roots in `open`.
struct OpenRoots {
    open: Arc<Mutex<HashSet<Root>>>,
}

impl DataAvailabilityCheck for OpenRoots {
    fn is_data_available(&self, root: Root) -> DataAvailability {
        if self.open.lock().unwrap().contains(&root) {
            DataAvailability::Available
        } else {
            DataAvailability::Unavailable
        }
    }
}

/// A gossip `execution_payload` message carrying `ssz`, the SSZ of one envelope of `slot`.
fn execution_payload_gossip(slot: u64, ssz: Vec<u8>) -> pb::GossipMessage {
    pb::GossipMessage {
        topic: pb::Topic::ExecutionPayload as i32,
        payload: Some(ethswarm_proto::common::Envelope {
            slot,
            payload_type: PayloadType::SignedExecutionPayloadEnvelope as i32,
            ssz,
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Data that is not available parks a gossip envelope and does not make it FULL. Available
/// data and an EL verdict of VALID do. A root that stays unavailable is put back and is never
/// FULL. A direct import does not park: this test admits both envelopes on gossip.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn needs_da_and_el() {
    let el = El::start().await;
    let f = fixture();
    let (block, post) = payload_block(&f, 0xb1, 1);
    let (other, other_post) = payload_block(&f, 0xb2, 2);
    let Fixture {
        core,
        config,
        anchor,
        ..
    } = f;
    let genesis_ms = u128::from(core.state(&anchor.block_root).unwrap().genesis_time) * 1000;
    let slot_ms = u128::from(config.slot_duration_ms());
    // The start of slot 1, so both slot-1 envelopes are current. The fixture clock is far ahead.
    let core = core.with_clock(clock_at(genesis_ms + slot_ms));
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&block, &other], &verify).await;
    let open = Arc::new(Mutex::new(HashSet::new()));
    let core = core
        .with_data_availability(OpenRoots {
            open: Arc::clone(&open),
        })
        .with_engine(el.client())
        .with_engine_timeout(el::ENGINE_TIMEOUT);
    let (sender, queue) = queue::<Minimal>(QUEUE);
    let dispatch = Dispatch::new(sender.clone(), Arc::clone(&verify), *config.fork_schedule());
    let writer = core
        .spawn(queue, Arc::clone(&verify), Handle::current())
        .unwrap();
    for signed in [
        envelope_of(&block, &post, &config),
        envelope_of(&other, &other_post, &config),
    ] {
        let (wire, why) = dispatch
            .verdict(execution_payload_gossip(
                signed.message.payload.slot_number,
                signed.as_ssz_bytes(),
            ))
            .await;
        assert_eq!(wire, Wire::Accept, "{why}");
    }
    assert!(
        el.new_payloads().is_empty(),
        "no newPayload before the data"
    );
    open.lock().unwrap().insert(root(&block));
    sender.notify_data();
    // The data wake is served before this item, so the release has started.
    sender.gossip().unwrap().await.unwrap();
    // `Dispatch` keeps a sender. The core stops only once every sender is gone.
    drop(dispatch);
    drop(sender);
    let core = tokio::task::spawn_blocking(move || writer.join().unwrap())
        .await
        .unwrap();
    assert!(
        core.payload_verified(&root(&block)),
        "available data and VALID"
    );
    assert!(
        !core.payload_verified(&root(&other)),
        "unavailable data is never FULL"
    );
    assert_eq!(el.new_payloads(), vec![hash(0xb1)]);
    assert_eq!(core.parked_envelopes(), 1);
    assert_eq!(
        core.execution_statuses().status(&hash(0xb1)),
        Some(ExecutionStatus::Valid)
    );
    assert_eq!(core.execution_statuses().status(&hash(0xb2)), None);
}

/// SYNCING imports an optimistic FULL payload, and a FULL child of it commits. A timeout is not
/// FULL. A delayed VALID answer is FULL only once it arrives. Data that is not available is
/// IGNORE on a direct import, and is never FULL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn optimistic_envelope_imports() {
    let el = El::start().await;
    let f = fixture();
    let (waiting, waiting_post) = payload_block(&f, 0xc1, 1);
    let (synced, synced_post) = payload_block(&f, 0xc2, 2);
    let (child, _) = full_child(&f, &synced, &synced_post, 0xc3);
    let (late, late_post) = payload_block(&f, 0xc4, 4);
    let (valid, valid_post) = payload_block(&f, 0xc5, 5);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(
        ready(core, &el),
        &[&waiting, &synced, &late, &valid],
        &verify,
    )
    .await;

    let core = core.with_data_availability(Data(DataAvailability::Unavailable));
    let (outcome, core) = step(core, envelope(&config, &waiting, &waiting_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::Ignored(ref why) if why.contains("not available")),
        "data failed: {outcome:?}"
    );
    assert!(!core.payload_verified(&root(&waiting)));
    assert_eq!(core.parked_envelopes(), 0);
    assert!(el.new_payloads().is_empty());

    let core = core.with_data_availability(Data(DataAvailability::Available));
    el.answer(hash(0xc2), Reply::Syncing);
    let (outcome, core) = step(core, envelope(&config, &synced, &synced_post), &verify).await;
    assert_eq!(
        outcome,
        Outcome::PayloadVerified {
            block_root: root(&synced)
        }
    );
    assert_eq!(
        core.execution_statuses().status(&hash(0xc2)),
        Some(ExecutionStatus::Optimistic)
    );
    let core = commit_all(core, &[&child], &verify).await;
    assert!(core.is_committed(&root(&child)), "a FULL child commits");

    let wait = Duration::from_millis(500);
    let nowhere = tempfile::tempdir().unwrap();
    let nobody = NewPayloadClient::new(
        nowhere.path().join("engine.sock"),
        ipc::testkit::own_cred().uid(),
        EngineSeq::new(ipc::testkit::fixture::v1_link()),
        NewPayloadMetrics::default(),
    );
    let (outcome, core) = step(
        core.with_engine(nobody).with_engine_timeout(wait),
        envelope(&config, &late, &late_post),
        &verify,
    )
    .await;
    assert!(
        matches!(outcome, Outcome::Ignored(_)),
        "timeout: {outcome:?}"
    );
    assert!(!core.payload_verified(&root(&late)));
    assert_eq!(core.execution_statuses().status(&hash(0xc4)), None);

    let delay = Duration::from_millis(200);
    el.answer(hash(0xc5), Reply::Delay(delay));
    let started = std::time::Instant::now();
    let (outcome, core) = step(
        core.with_engine(el.client())
            .with_engine_timeout(el::ENGINE_TIMEOUT),
        envelope(&config, &valid, &valid_post),
        &verify,
    )
    .await;
    assert!(
        started.elapsed() >= delay,
        "the payload is not FULL before the EL answers"
    );
    assert_eq!(
        outcome,
        Outcome::PayloadVerified {
            block_root: root(&valid)
        }
    );
    assert_eq!(
        core.execution_statuses().status(&hash(0xc5)),
        Some(ExecutionStatus::Valid)
    );
    assert!(
        !core.payload_verified(&root(&waiting)),
        "unavailable data was not imported"
    );
    assert_eq!(core.parked_envelopes(), 0);
}

/// An invalid copy does not commit `Seen`. The valid copy is ACCEPT, and the envelope imports.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_then_valid_copy() {
    let el = El::start().await;
    let f = fixture();
    let (block, post) = payload_block(&f, 0xd1, 1);
    let Fixture {
        core,
        config,
        anchor,
        ..
    } = f;
    let genesis_ms = u128::from(core.state(&anchor.block_root).unwrap().genesis_time) * 1000;
    let slot_ms = u128::from(config.slot_duration_ms());
    // The start of slot 1, so the slot-1 envelope is current. The fixture clock is far ahead.
    let core = core.with_clock(clock_at(genesis_ms + slot_ms));
    let committed = FakeVerify::new(Answer::Valid);
    let core = commit_all(ready(core, &el), &[&block], &committed).await;
    let verify = FakeVerify::answers(vec![Answer::Invalid, Answer::Valid]);
    let (sender, queue) = queue::<Minimal>(QUEUE);
    let dispatch = Dispatch::new(sender.clone(), Arc::clone(&verify), *config.fork_schedule());
    let writer = core
        .spawn(queue, FakeVerify::new(Answer::Valid), Handle::current())
        .unwrap();
    let signed = envelope_of(&block, &post, &config);
    let message = pb::GossipMessage {
        topic: pb::Topic::ExecutionPayload as i32,
        payload: Some(ethswarm_proto::common::Envelope {
            slot: signed.message.payload.slot_number,
            payload_type: PayloadType::SignedExecutionPayloadEnvelope as i32,
            ssz: signed.as_ssz_bytes(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let (wire, why) = dispatch.verdict(message.clone()).await;
    assert_eq!(wire, Wire::Reject, "{why}");
    assert_eq!(verify.calls().len(), 1);
    let (wire, why) = dispatch.verdict(message).await;
    assert_eq!(wire, Wire::Accept, "{why}");
    assert_eq!(verify.calls().len(), 2, "no second BLS after ACCEPT");
    // `Dispatch` keeps a sender. The core stops only once every sender is gone.
    drop(dispatch);
    drop(sender);
    let core = tokio::task::spawn_blocking(move || writer.join().unwrap())
        .await
        .unwrap();
    assert!(core
        .seen()
        .has_execution_payload_envelope(root(&block), signed.message.builder_index));
    assert!(core.payload_verified(&root(&block)));
    assert_eq!(el.new_payloads(), vec![hash(0xd1)]);
}

/// The answer that sets the EL contradiction drops a parked envelope. It does not import later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_answer_that_sets_the_el_contradiction_drops_the_park() {
    let el = El::start().await;
    let f = fixture();
    let (first, first_post) = payload_block(&f, 0xe1, 1);
    let (second, second_post) = payload_block(&f, 0xe1, 2);
    let (pending, pending_post) = payload_block(&f, 0xe3, 3);
    let Fixture {
        core,
        config,
        anchor,
        ..
    } = f;
    let genesis_ms = u128::from(core.state(&anchor.block_root).unwrap().genesis_time) * 1000;
    let slot_ms = u128::from(config.slot_duration_ms());
    // The start of slot 1, so the slot-1 envelope is current. The fixture clock is far ahead.
    let core = core.with_clock(clock_at(genesis_ms + slot_ms));
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(ready(core, &el), &[&first, &second, &pending], &verify).await;
    let core = core.with_data_availability(Data(DataAvailability::Unavailable));
    let (sender, queue) = queue::<Minimal>(QUEUE);
    let dispatch = Dispatch::new(sender.clone(), Arc::clone(&verify), *config.fork_schedule());
    let writer = core
        .spawn(queue, Arc::clone(&verify), Handle::current())
        .unwrap();
    let signed = envelope_of(&pending, &pending_post, &config);
    let (wire, why) = dispatch
        .verdict(execution_payload_gossip(
            signed.message.payload.slot_number,
            signed.as_ssz_bytes(),
        ))
        .await;
    assert_eq!(wire, Wire::Accept, "{why}");
    drop(dispatch);
    drop(sender);
    let core = tokio::task::spawn_blocking(move || writer.join().unwrap())
        .await
        .unwrap();
    assert_eq!(core.parked_envelopes(), 1);
    let core = core.with_data_availability(Data(DataAvailability::Available));
    el.answer(hash(0xe1), invalid_on(&first_post));
    let (outcome, core) = step(core, envelope(&config, &first, &first_post), &verify).await;
    assert!(
        matches!(outcome, Outcome::InvalidEnvelope(_)),
        "{outcome:?}"
    );
    assert_eq!(core.parked_envelopes(), 1, "no release without a data wake");
    assert!(!core.execution_statuses().el_contradiction());
    el.answer(hash(0xe1), Reply::Valid);
    let (outcome, core) = step(core, envelope(&config, &second, &second_post), &verify).await;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    assert!(core.execution_statuses().el_contradiction());
    assert_eq!(core.parked_envelopes(), 0);
    assert!(!core.payload_verified(&root(&pending)));
}

/// Data that was available when newPayload started, and is not when the verdict lands, is not
/// FULL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_that_closes_while_new_payload_is_out_is_not_full() {
    let el = El::start().await;
    let f = fixture();
    let (block, post) = payload_block(&f, 0xf1, 1);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let open = Arc::new(Mutex::new(HashSet::from([root(&block)])));
    let core = commit_all(
        core.with_data_availability(OpenRoots {
            open: Arc::clone(&open),
        })
        .with_engine(el.client())
        .with_engine_timeout(el::ENGINE_TIMEOUT),
        &[&block],
        &verify,
    )
    .await;
    el.answer(hash(0xf1), Reply::Delay(Duration::from_secs(1)));
    let (sender, queue) = queue::<Minimal>(QUEUE);
    let writer = core
        .spawn(queue, Arc::clone(&verify), Handle::current())
        .unwrap();
    let reply = sender
        .envelope(envelope_of(&block, &post, &config))
        .expect("the queue must have room");
    let saw = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if el.new_payloads().contains(&hash(0xf1)) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        saw.is_ok(),
        "newPayload must start while the data is available"
    );
    open.lock().unwrap().clear();
    let outcome = reply.await.expect("the core must answer").outcome;
    drop(sender);
    let core = tokio::task::spawn_blocking(move || writer.join().unwrap())
        .await
        .unwrap();
    assert!(
        matches!(outcome, Outcome::Ignored(ref why) if why.contains("not available")),
        "{outcome:?}"
    );
    assert!(!core.payload_verified(&root(&block)));
    assert_eq!(el.new_payloads(), vec![hash(0xf1)]);
}

/// An unverified parked copy does not take the place of a verified gossip copy, and Seen is not
/// the only record of a copy the park dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unverified_parked_copy_does_not_drop_the_valid_gossip_copy() {
    let el = El::start().await;
    let f = fixture();
    let (block, post) = payload_block(&f, 0xf2, 1);
    let Fixture {
        core,
        config,
        anchor,
        ..
    } = f;
    let genesis_ms = u128::from(core.state(&anchor.block_root).unwrap().genesis_time) * 1000;
    let slot_ms = u128::from(config.slot_duration_ms());
    let core = core.with_clock(clock_at(genesis_ms + slot_ms));
    let verify = FakeVerify::new(Answer::Valid);
    let mut core = commit_all(ready(core, &el), &[&block], &verify).await;
    let mut bad = envelope_of(&block, &post, &config);
    bad.message.payload.block_hash = hash(0xff);
    let open = Arc::new(Mutex::new(HashSet::new()));
    core = core.with_data_availability(OpenRoots {
        open: Arc::clone(&open),
    });
    core.plant_unverified_envelope(bad);
    let (sender, queue) = queue::<Minimal>(QUEUE);
    let dispatch = Dispatch::new(sender.clone(), Arc::clone(&verify), *config.fork_schedule());
    let writer = core
        .spawn(queue, Arc::clone(&verify), Handle::current())
        .unwrap();
    let signed = envelope_of(&block, &post, &config);
    let (wire, why) = dispatch
        .verdict(execution_payload_gossip(
            signed.message.payload.slot_number,
            signed.as_ssz_bytes(),
        ))
        .await;
    assert_eq!(wire, Wire::Accept, "{why}");
    open.lock().unwrap().insert(root(&block));
    sender.notify_data();
    sender.gossip().unwrap().await.unwrap();
    drop(dispatch);
    drop(sender);
    let core = tokio::task::spawn_blocking(move || writer.join().unwrap())
        .await
        .unwrap();
    assert!(
        core.payload_verified(&root(&block)),
        "the verified copy imports"
    );
    assert!(core
        .seen()
        .has_execution_payload_envelope(root(&block), signed.message.builder_index));
    assert_eq!(el.new_payloads(), vec![hash(0xf2)]);
}

/// The park key is the post-state bid, or the proposer of a self-build, not the envelope index.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_park_key_is_the_verified_proposer() {
    let el = El::start().await;
    let f = fixture();
    let (block, post) = payload_block(&f, 0xf3, 1);
    let Fixture { core, config, .. } = f;
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(ready(core, &el), &[&block], &verify).await;
    let mut forged = envelope_of(&block, &post, &config);
    let bid = post.latest_execution_payload_bid.builder_index;
    let expected = if bid == u64::MAX {
        post.latest_block_header.proposer_index
    } else {
        bid
    };
    forged.message.builder_index = expected.wrapping_add(1);
    assert_ne!(forged.message.builder_index, expected);
    assert_eq!(core.parked_proposer(&forged), expected);
}

/// A parked envelope leaves once the store moves more than [`MAX_PARKED_AGE_SLOTS`] past it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parked_envelope_expires_past_its_age() {
    let el = El::start().await;
    let f = fixture();
    let (block, post) = payload_block(&f, 0xf4, 1);
    let (later, _) = payload_block(&f, 0xf5, 2);
    let Fixture {
        core,
        config,
        anchor,
        ..
    } = f;
    let genesis_ms = u128::from(core.state(&anchor.block_root).unwrap().genesis_time) * 1000;
    let slot_ms = u128::from(config.slot_duration_ms());
    let clock = SetClock::at(genesis_ms + slot_ms);
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(
        core.with_clock(clock.clock())
            .with_data_availability(Data(DataAvailability::Unavailable))
            .with_engine(el.client())
            .with_engine_timeout(el::ENGINE_TIMEOUT),
        &[&block],
        &verify,
    )
    .await;
    let (sender, queue) = queue::<Minimal>(QUEUE);
    let dispatch = Dispatch::new(sender.clone(), Arc::clone(&verify), *config.fork_schedule());
    let writer = core
        .spawn(queue, Arc::clone(&verify), Handle::current())
        .unwrap();
    let signed = envelope_of(&block, &post, &config);
    let (wire, why) = dispatch
        .verdict(execution_payload_gossip(
            signed.message.payload.slot_number,
            signed.as_ssz_bytes(),
        ))
        .await;
    assert_eq!(wire, Wire::Accept, "{why}");
    clock.set(genesis_ms + slot_ms * u128::from(1 + MAX_PARKED_AGE_SLOTS + 1));
    let served = sender
        .import(later)
        .expect("the queue must have room")
        .await
        .expect("the core must answer");
    assert!(
        matches!(served.outcome, Outcome::Committed { .. }),
        "{:?}",
        served.outcome
    );
    drop(dispatch);
    drop(sender);
    let core = tokio::task::spawn_blocking(move || writer.join().unwrap())
        .await
        .unwrap();
    assert_eq!(core.parked_envelopes(), 0, "the envelope is past its age");
}

/// A tick that fails without moving the store does not spin the catch-up loop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_tick_does_not_spin_the_catch_up() {
    let f = fixture();
    let (block, _) = payload_block(&f, 0xf6, 1);
    let start = f.core.fork_choice().time_ms();
    let slot_ms = f.config.slot_duration_ms();
    let at = Arc::new(AtomicU64::new(start.saturating_add(slot_ms)));
    let failed = Arc::new(AtomicU64::new(0));
    let clock = SetClock::at(u128::from(start) + u128::from(slot_ms) * 3);
    let verify = FakeVerify::new(Answer::Valid);
    let core = f
        .core
        .with_clock(clock.clock())
        .with_tick_cap_slots(1)
        .with_failing_tick(Arc::clone(&at), Arc::clone(&failed));
    let (sender, queue) = queue::<Minimal>(QUEUE);
    let writer = core.spawn(queue, verify, Handle::current()).unwrap();
    let served = sender
        .import(block)
        .expect("the queue must have room")
        .await
        .expect("the core must answer");
    assert!(
        matches!(served.outcome, Outcome::Committed { .. }),
        "{:?}",
        served.outcome
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    let spins = failed.load(Ordering::SeqCst);
    drop(sender);
    let _core = tokio::task::spawn_blocking(move || writer.join().unwrap())
        .await
        .unwrap();
    assert!(
        spins < 40,
        "a failing tick spun the catch-up loop {spins} times"
    );
}
