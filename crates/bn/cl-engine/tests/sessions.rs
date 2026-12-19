//! Caller sessions of the engine queue: what a new session leaves of the one before it. cl-chain
//! opens a session when it starts, and again when cl-engine has restarted. The calls are
//! forkchoiceUpdated calls, told apart by the number the mock EL records.

mod common;

use cl_engine::client::{CallError, Config, EngineEndpoint};
use cl_engine::queue::{gate, Queue, QUEUE_DEPTH};
use common::{required_methods, test_secret, MockEl};
use ipc::hello::Generation;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::task::JoinHandle;

const FORKCHOICE: &str = "engine_forkchoiceUpdatedV4";
/// Every job's timeout: the wait for a gap too. A call that waits one out is answered `Timeout`,
/// so a test sees the wrong answer.
const TIMEOUT: Duration = Duration::from_secs(4);
/// A guard against a hang, well past [`TIMEOUT`].
const WAIT: Duration = Duration::from_secs(20);

type Answer = Result<Value, CallError>;

async fn start() -> (MockEl, Queue) {
    let secret = test_secret([0x61; 32]);
    let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
    let config = Config::new(EngineEndpoint::parse(&mock.url(), false).unwrap(), secret);
    (mock, Queue::connect(config, 1).await.unwrap())
}

/// Opens the session `id`, and gives the queue for its calls.
fn open(queue: &Queue, id: u64) -> Queue {
    let session = Generation::new(id).unwrap();
    queue.open_session(session);
    queue.in_session(session)
}

/// A call for `seq` that the mock EL records as `n`.
fn call(queue: &Queue, seq: u64, n: u64) -> JoinHandle<Answer> {
    let queue = queue.clone();
    tokio::spawn(async move { queue.call(seq, FORKCHOICE, json!([n]), TIMEOUT).await })
}

async fn answer(call: JoinHandle<Answer>, what: &str) -> Answer {
    tokio::time::timeout(WAIT, call)
        .await
        .unwrap_or_else(|_| panic!("{what} is not answered"))
        .unwrap()
}

/// The EL has answered `call`.
async fn served(call: JoinHandle<Answer>, what: &str) {
    let answer = answer(call, what).await;
    assert!(answer.is_ok(), "{what}: {answer:?}");
}

/// The calls that reached the EL, in order.
fn sent(mock: &MockEl) -> Vec<u64> {
    mock.seen()
        .into_iter()
        .filter(|seen| seen.method == FORKCHOICE)
        .filter_map(|seen| seen.seq)
        .collect()
}

/// Waits until `n` messages wait for the worker.
async fn waiting(queue: &Queue, n: usize) {
    tokio::time::timeout(WAIT, async {
        while queue.waiting() != n {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{} messages wait, not {n}", queue.waiting()));
}

/// `call` was answered `STALE_SESSION`.
async fn stale(call: JoinHandle<Answer>, what: &str) {
    let answer = answer(call, what).await;
    assert!(
        matches!(answer, Err(CallError::StaleSession)),
        "{what}: {answer:?}"
    );
}

/// The old session leaves a call at the EL and another one behind it in the queue. The new
/// session's first call waits for the EL's answer to the first. The second is never sent.
#[tokio::test]
async fn a_new_session_waits_for_the_call_at_the_el_and_drops_the_queued_one() {
    let (mock, queue) = start().await;
    let old = open(&queue, 1);
    mock.hold_next();
    let at_the_el = call(&old, 1, 11);
    mock.wait_for_method(FORKCHOICE).await;
    let queued = call(&old, 2, 12);
    waiting(&queue, 1).await;

    let new = open(&queue, 2);
    let first = call(&new, 1, 21);
    waiting(&queue, 2).await;
    // Nothing of the new session goes out while the EL has the old call.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(sent(&mock), [11], "sent beside the old call");
    assert!(!first.is_finished());

    mock.release();
    served(at_the_el, "the call at the EL").await;
    served(first, "the new call").await;
    let queued = answer(queued, "the queued call").await;
    assert!(matches!(queued, Err(CallError::StaleSession)), "{queued:?}");
    assert_eq!(sent(&mock), [11, 21]);
}

/// The old session leaves a gap, with a call behind it. The new session starts at `seq` 1 and
/// does not wait for the gap. The old call takes no `seq` of it.
#[tokio::test]
async fn a_new_session_does_not_wait_for_a_gap_of_the_old_one() {
    let (mock, queue) = start().await;
    let old = open(&queue, 1);
    let behind = call(&old, 2, 12);
    tokio::task::yield_now().await;
    waiting(&queue, 0).await;
    let new = open(&queue, 2);
    stale(behind, "the call behind the gap").await;
    served(call(&new, 1, 21), "the new call").await;
    served(call(&new, 2, 22), "the second new call").await;
    assert_eq!(sent(&mock), [21, 22]);
}

/// The old session has a gated call behind the one at the EL when a new session opens, and the
/// EL's connection is lost. The held call does not ask its caller, and it opens no connection.
#[tokio::test]
async fn a_held_call_of_a_retired_session_neither_reconnects_nor_asks_its_caller() {
    let (mock, queue) = start().await;
    let old = open(&queue, 1);
    let (gate, asked) = gate();
    let caller = old.clone();
    let held = tokio::spawn(async move {
        let call = caller.call_gated(2, FORKCHOICE, json!([12]), TIMEOUT, None, gate);
        call.await
    });
    tokio::task::yield_now().await;
    waiting(&queue, 0).await;
    mock.hold_next();
    // The EL's silence for this long costs the connection.
    let silence = Duration::from_millis(300);
    let first = tokio::spawn(async move { old.call(1, FORKCHOICE, json!([11]), silence).await });
    mock.wait_for_method(FORKCHOICE).await;
    open(&queue, 2);
    let first = answer(first, "the call at the EL").await;
    assert!(matches!(first, Err(CallError::Timeout)), "{first:?}");
    stale(held, "the held call").await;
    let asked = tokio::time::timeout(WAIT, asked.prompted()).await;
    assert!(asked.expect("the worker drops the held call").is_none());
    assert_eq!(mock.capability_calls(), 1, "a reconnect");
    assert_eq!(sent(&mock), [11]);
}

/// A call of a retired session that was never sent is answered `STALE_SESSION`, wherever it
/// waits past its send-by, and though the new session sends nothing. `TIMEOUT` is for a call of
/// the live session.
#[tokio::test]
async fn an_unsent_call_of_a_retired_session_is_never_answered_timeout() {
    let short = Duration::from_millis(300);
    let brief = |queue: &Queue, seq: u64| {
        let queue = queue.clone();
        tokio::spawn(async move { queue.call(seq, FORKCHOICE, json!([seq]), short).await })
    };

    // Behind a gap.
    let (mock, queue) = start().await;
    let old = open(&queue, 1);
    let behind = brief(&old, 5);
    tokio::task::yield_now().await;
    waiting(&queue, 0).await;
    open(&queue, 2);
    stale(behind, "behind a gap").await;
    // Late, with its send-by past.
    let past = Some(tokio::time::Instant::now() - Duration::from_secs(1));
    // The order of two ready branches may be random: one try is not enough.
    for _ in 0..16 {
        let late = old.call_by(6, FORKCHOICE, json!([6]), TIMEOUT, past).await;
        assert!(matches!(late, Err(CallError::StaleSession)), "{late:?}");
    }
    assert_eq!(sent(&mock), Vec::<u64>::new());

    // In the worker's channel, and waiting for room in it, while a call is at the EL.
    let (mock, queue) = start().await;
    let old = open(&queue, 1);
    mock.hold_next();
    let at_the_el = call(&old, 1, 1);
    mock.wait_for_method(FORKCHOICE).await;
    let full = QUEUE_DEPTH as u64;
    let queued: Vec<_> = (2..full + 12).map(|seq| brief(&old, seq)).collect();
    waiting(&queue, QUEUE_DEPTH).await;
    open(&queue, 2);
    for (n, queued) in queued.into_iter().enumerate() {
        stale(queued, &format!("queued call {n}")).await;
    }
    mock.release();
    served(at_the_el, "the call at the EL").await;
    assert_eq!(sent(&mock), [1]);
}

/// A `seq` that the old session gives back late is not one of the new session: its calls 1 and 2
/// still run.
#[tokio::test]
async fn a_late_release_of_a_retired_session_takes_no_seq_of_the_new_one() {
    let (mock, queue) = start().await;
    let old = open(&queue, 1);
    let new = open(&queue, 2);
    old.release(1).await.unwrap();
    served(call(&new, 1, 21), "the first call").await;
    old.release(2).await.unwrap();
    served(call(&new, 2, 22), "the second call").await;
    assert_eq!(sent(&mock), [21, 22]);
}

/// A call in a session that is not the open one is refused at once, and does not wait behind its
/// `seq`: a session that cl-engine does not know (it has restarted), with none open or another
/// one, and a retired one. The `seq` is the next one of the open session.
#[tokio::test]
async fn a_call_in_a_session_that_is_not_open_is_refused_at_once() {
    let (mock, queue) = start().await;
    let unknown = queue.in_session(Generation::new(7).unwrap());
    stale(call(&unknown, 57, 57), "with no session open").await;
    let old = open(&queue, 1);
    served(call(&old, 1, 11), "the old call").await;
    let new = open(&queue, 2);
    served(call(&new, 1, 21), "the new call").await;
    stale(call(&unknown, 2, 72), "an unknown session").await;
    stale(call(&old, 2, 12), "a retired session").await;
    served(call(&new, 2, 22), "the next call").await;
    assert_eq!(sent(&mock), [11, 21, 22]);
}
