//! Hanging beacon nodes for per-attempt budget tests.
//!
//! The wiremock fleet hangs in real time. The paused stubs hang on the paused
//! test clock, so a stalled runner cannot spend a budget.
//!
//! Each row in [`BUDGETED_OPERATIONS`] is one converted query-first site.
//! Broadcast topics are off so topic-gated submissions take the query_first arm.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use beacon::{BeaconClient, BeaconClientConfig};
use eth_types::{ForkName, ForkSchedule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};

use rvc_bn_manager::{
    AttestationApi, BeaconError, BlockProducer, BnManager, BnManagerConfig, BroadcastTopics,
    DutiesProvider, NodeStatusApi, OperationTimeouts, PayloadAttestationApi, SignedBeaconBlock,
    SyncCommitteeApi, VersionedAttestation, ATTEMPT_TIMEOUT_FLOOR,
};

/// How long each fixture BN waits before responding. Longer than any row budget.
const HANG: Duration = Duration::from_millis(400);

/// Operation budget installed on the non-vacuity fixture. Shorter than [`HANG`].
const BUDGET: Duration = Duration::from_millis(80);

/// Row budget. Tens of ms and well below [`ATTEMPT_TIMEOUT_FLOOR`].
const ROW_BUDGET: Duration = Duration::from_millis(40);

type OpFut<'a> = Pin<Box<dyn Future<Output = Result<(), BeaconError>> + Send + 'a>>;

/// One budgeted operation. One row per converted site.
struct BudgetedOperation {
    op_name: &'static str,
    invoke: for<'a> fn(&'a BnManager) -> OpFut<'a>,
}

fn op_get_attester_duties(manager: &BnManager) -> OpFut<'_> {
    Box::pin(async {
        let indices = vec!["1".to_string()];
        manager.get_attester_duties(1, &indices).await.map(|_| ())
    })
}

fn op_get_proposer_duties(manager: &BnManager) -> OpFut<'_> {
    Box::pin(async {
        let schedule = ForkSchedule::unscheduled_gloas();
        manager.get_proposer_duties(1, &schedule).await.map(|_| ())
    })
}

fn op_post_sync_committee_duties(manager: &BnManager) -> OpFut<'_> {
    Box::pin(async {
        let indices = vec!["1".to_string()];
        manager.post_sync_committee_duties(1, &indices).await.map(|_| ())
    })
}

fn op_post_ptc_duties(manager: &BnManager) -> OpFut<'_> {
    Box::pin(async {
        let indices = vec!["1".to_string()];
        manager.post_ptc_duties(1, &indices).await.map(|_| ())
    })
}

fn op_publish_block_ssz(manager: &BnManager) -> OpFut<'_> {
    Box::pin(async { manager.publish_block_ssz(&[], "deneb", false, None).await })
}

fn op_get_attestation_data(manager: &BnManager) -> OpFut<'_> {
    Box::pin(async { manager.get_attestation_data(1, 0).await.map(|_| ()) })
}

fn op_submit_attestation(manager: &BnManager) -> OpFut<'_> {
    Box::pin(async {
        let attestations = VersionedAttestation::Electra(vec![]);
        manager.submit_attestation(&attestations).await.map(|_| ())
    })
}

fn op_get_aggregate_attestation(manager: &BnManager) -> OpFut<'_> {
    Box::pin(async {
        manager.get_aggregate_attestation(1, "0x11", Some(0), ForkName::Electra).await.map(|_| ())
    })
}

fn op_get_payload_attestation_data(manager: &BnManager) -> OpFut<'_> {
    Box::pin(async { manager.get_payload_attestation_data(1).await.map(|_| ()) })
}

fn op_submit_payload_attestations(manager: &BnManager) -> OpFut<'_> {
    Box::pin(async { manager.submit_payload_attestations(&[]).await })
}

fn op_get_block_root(manager: &BnManager) -> OpFut<'_> {
    Box::pin(async { manager.get_block_root("33").await.map(|_| ()) })
}

fn op_get_sync_committee_contribution(manager: &BnManager) -> OpFut<'_> {
    Box::pin(async { manager.get_sync_committee_contribution(1, 0, "0x11").await.map(|_| ()) })
}

fn op_publish_block(manager: &BnManager) -> OpFut<'_> {
    // `submit()`'s query_first arm. The other submit() callers share this arm.
    Box::pin(async {
        let signed = sample_signed_block();
        manager.publish_block(&signed, "deneb", None).await
    })
}

fn sample_signed_block() -> SignedBeaconBlock {
    SignedBeaconBlock {
        message: eth_types::external_vector_deneb_block(),
        signature: vec![0xaa; 96],
    }
}

/// Converted operations, named. `publish_block` is the generic `submit`
/// helper's query_first arm (broadcast off). `get_block_root` uses the
/// attestation-fetch budget so a hung node cannot hold head capture.
static BUDGETED_OPERATIONS: &[BudgetedOperation] = &[
    BudgetedOperation { op_name: "get_attester_duties", invoke: op_get_attester_duties },
    BudgetedOperation { op_name: "get_proposer_duties", invoke: op_get_proposer_duties },
    BudgetedOperation {
        op_name: "post_sync_committee_duties",
        invoke: op_post_sync_committee_duties,
    },
    BudgetedOperation { op_name: "post_ptc_duties", invoke: op_post_ptc_duties },
    BudgetedOperation { op_name: "publish_block_ssz", invoke: op_publish_block_ssz },
    BudgetedOperation { op_name: "get_block_root", invoke: op_get_block_root },
    BudgetedOperation { op_name: "get_attestation_data", invoke: op_get_attestation_data },
    BudgetedOperation { op_name: "submit_attestation", invoke: op_submit_attestation },
    BudgetedOperation {
        op_name: "get_aggregate_attestation",
        invoke: op_get_aggregate_attestation,
    },
    BudgetedOperation {
        op_name: "get_payload_attestation_data",
        invoke: op_get_payload_attestation_data,
    },
    BudgetedOperation {
        op_name: "submit_payload_attestations",
        invoke: op_submit_payload_attestations,
    },
    BudgetedOperation {
        op_name: "get_sync_committee_contribution",
        invoke: op_get_sync_committee_contribution,
    },
    BudgetedOperation { op_name: "publish_block", invoke: op_publish_block },
];

struct HangingFleet {
    servers: Vec<MockServer>,
    manager: BnManager,
    budget: Duration,
    hang: Duration,
}

impl HangingFleet {
    async fn start(n: usize, budget: Duration, hang: Duration, broadcast: bool) -> Self {
        assert!(n > 0, "fleet needs at least one BN");
        assert!(hang > budget, "hang must outlast the operation budget");
        let mut servers = Vec::with_capacity(n);
        for _ in 0..n {
            let server = MockServer::start().await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(200).set_body_string("{}").set_delay(hang))
                .mount(&server)
                .await;
            servers.push(server);
        }
        let endpoints = servers.iter().map(|server| server.uri()).collect();
        let manager = fleet_manager(endpoints, budget, broadcast);
        Self { servers, manager, budget, hang }
    }

    /// Wall time until the delayed BN actually responds.
    async fn probe_hang(&self) -> Duration {
        let client = BeaconClient::for_test(
            BeaconClientConfig::new(self.servers[0].uri())
                .with_timeout(self.hang + Duration::from_secs(2)),
        )
        .unwrap();
        let started = Instant::now();
        let _ = client.get_genesis().await;
        started.elapsed()
    }
}

/// Manager over `endpoints` with every operation budget set to `budget`.
/// `broadcast` off takes the query_first arm of each topic-gated submission.
fn fleet_manager(endpoints: Vec<String>, budget: Duration, broadcast: bool) -> BnManager {
    let timeouts = OperationTimeouts {
        block_production: budget,
        block_publication: budget,
        attestation_fetch: budget,
        attestation_submit: budget,
        aggregate_fetch: budget,
        aggregate_submit: budget,
        sync_message: budget,
        sync_contribution: budget,
        duty_fetch: budget,
        preparation: budget,
    };
    let mut config = BnManagerConfig::new(endpoints);
    config.broadcast_topics = if broadcast {
        BroadcastTopics::default()
    } else {
        BroadcastTopics {
            attestations: false,
            blocks: false,
            sync_committee: false,
            subscriptions: false,
        }
    };
    BnManager::for_test(config).unwrap().with_operation_timeouts(timeouts)
}

#[tokio::test]
async fn harness_actually_hangs_past_the_budget() {
    for op in BUDGETED_OPERATIONS {
        let _ = (op.op_name, op.invoke);
    }

    let fleet = HangingFleet::start(2, BUDGET, HANG, false).await;
    assert!(fleet.hang > fleet.budget);
    assert_eq!(fleet.servers.len(), 2);
    // The manager is part of the fixture the rows drive. Touch it so the field
    // stays live without running the operation table.
    let _ = fleet.manager.health_scores().await;

    let elapsed = fleet.probe_hang().await;
    assert!(
        elapsed > fleet.budget,
        "measured hang {elapsed:?} did not exceed the operation budget {:?}; rows would pass for free",
        fleet.budget
    );
    assert!(
        elapsed + Duration::from_millis(30) >= fleet.hang,
        "wiremock responded in {elapsed:?}, configured hang is {:?}",
        fleet.hang
    );
}

/// One paused stub BN hangs past the floor. Each row ends with its own
/// `OperationTimeout` after the row budget, and before the floor and the hang.
///
/// The clock is paused, and only the test moves it. The stub runs on the test
/// runtime, so its hang follows the paused clock, and a stalled runner cannot
/// let it answer early (#1277). Before each tick, the row's request is at the
/// stub.
#[tokio::test(flavor = "current_thread")]
async fn every_converted_site_still_returns_operation_timeout() {
    tokio::time::pause();
    assert_eq!(BUDGETED_OPERATIONS.len(), 13, "one row per converted operation");
    let names: Vec<&str> = BUDGETED_OPERATIONS.iter().map(|op| op.op_name).collect();
    assert_eq!(
        names,
        [
            "get_attester_duties",
            "get_proposer_duties",
            "post_sync_committee_duties",
            "post_ptc_duties",
            "publish_block_ssz",
            "get_block_root",
            "get_attestation_data",
            "submit_attestation",
            "get_aggregate_attestation",
            "get_payload_attestation_data",
            "submit_payload_attestations",
            "get_sync_committee_contribution",
            "publish_block",
        ]
    );
    assert!(
        ROW_BUDGET + TICK < ATTEMPT_TIMEOUT_FLOOR,
        "an uncapped floor ({ATTEMPT_TIMEOUT_FLOOR:?}) must end after the row budget ({ROW_BUDGET:?}) and its tick"
    );
    assert!(HANG > ATTEMPT_TIMEOUT_FLOOR, "a missing deadline must outlast the floor");

    let bn = paused_stub(200, "{}", HANG).await;
    let manager = fleet_manager(vec![bn.uri.clone()], ROW_BUDGET, false);
    for op in BUDGETED_OPERATIONS {
        let sent = bn.hits.load(Ordering::SeqCst);
        let start = tokio::time::Instant::now();
        let call = (op.invoke)(&manager);
        tokio::pin!(call);
        let at_stub = || bn.hits.load(Ordering::SeqCst) > sent;
        let ended = tick_until(&mut call, start, HANG, at_stub, || false).await;
        let elapsed = start.elapsed();
        assert!(
            elapsed >= ROW_BUDGET && elapsed < ATTEMPT_TIMEOUT_FLOOR && elapsed < HANG,
            "{} elapsed {elapsed:?}; a missing inner deadline waits for the hang ({HANG:?}) and an immediate error is under the budget ({ROW_BUDGET:?})",
            op.op_name
        );
        let err =
            ended.expect("a call that ended before the hang has an output").expect_err(op.op_name);
        assert!(
            matches!(err, BeaconError::OperationTimeout { ref operation, .. } if operation == op.op_name),
            "{} returned {err:?}",
            op.op_name
        );
    }
}

/// One step of the paused clock. A paused timer can end one tick late,
/// because tokio rounds a deadline up to the next millisecond.
const TICK: Duration = Duration::from_millis(1);

/// Real-time bound of a wait for loopback progress. It is a hang guard: no
/// test step waits for this time to pass.
const LOOPBACK_WAIT: Duration = Duration::from_secs(10);

/// HTTP/1.1 stub on the test runtime.
struct PausedStub {
    uri: String,
    /// Requests whose headers arrived.
    hits: Arc<AtomicUsize>,
    /// Answers written to the socket.
    answers: Arc<AtomicUsize>,
}

/// Start a stub that answers each request `delay` after its headers arrive,
/// with `status` and `body`. The delay is a sleep on the test clock, so a
/// paused clock holds the answer until the test moves the clock.
async fn paused_stub(status: u16, body: &'static str, delay: Duration) -> PausedStub {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let answers = Arc::new(AtomicUsize::new(0));
    let (hits_task, answers_task) = (Arc::clone(&hits), Arc::clone(&answers));
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (hits, answers) = (Arc::clone(&hits_task), Arc::clone(&answers_task));
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|window| window == b"\r\n\r\n") {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                    if buf.len() > 16_384 {
                        return;
                    }
                }
                hits.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(delay).await;
                let head = format!(
                    "HTTP/1.1 {status} x\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(body.as_bytes()).await;
                answers.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    PausedStub { uri: format!("http://{addr}"), hits, answers }
}

/// True when `counter` has counted at least one event.
fn reached(counter: &AtomicUsize) -> bool {
    counter.load(Ordering::SeqCst) >= 1
}

/// `(latency EMA, error rate)` of each health tracker, read without a wait.
/// `None` when a writer holds the lock.
fn trackers_now(manager: &BnManager) -> Option<Vec<(Option<f64>, f64)>> {
    let read = std::pin::pin!(manager.health_trackers().read());
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match read.poll(&mut cx) {
        std::task::Poll::Ready(trackers) => Some(
            trackers
                .iter()
                .map(|tracker| (tracker.latency_ema_ms(), tracker.error_rate()))
                .collect(),
        ),
        std::task::Poll::Pending => None,
    }
}

/// Poll `call` and yield, without a clock move, until `done()` or until
/// `call` ends. `call` is polled once before each check, and in one more
/// round after `done()`, so a task that a tick woke can still end `call`
/// before the next tick. `Some` is the output of an ended call. Fails after
/// [`LOOPBACK_WAIT`] of real time.
async fn poll_without_clock<T>(
    call: &mut (impl Future<Output = T> + Unpin),
    waiting_for: &str,
    done: impl Fn() -> bool,
) -> Option<T> {
    let guard = Instant::now() + LOOPBACK_WAIT;
    loop {
        tokio::select! {
            biased;
            output = &mut *call => return Some(output),
            _ = tokio::task::yield_now() => {}
        }
        if done() {
            tokio::select! {
                biased;
                output = &mut *call => return Some(output),
                _ = tokio::task::yield_now() => return None,
            }
        }
        assert!(
            Instant::now() < guard,
            "no progress in {LOOPBACK_WAIT:?} of real time, waiting for {waiting_for}"
        );
    }
}

/// Move the paused clock one tick at a time until `stop()`, until `call`
/// ends, or until the clock reaches `limit` after `start`. Before each tick,
/// wait until `settled()`, so a slow loopback cannot spend the budget. `Some`
/// is the output of an ended call.
async fn tick_until<T>(
    call: &mut (impl Future<Output = T> + Unpin),
    start: tokio::time::Instant,
    limit: Duration,
    settled: impl Fn() -> bool,
    stop: impl Fn() -> bool,
) -> Option<T> {
    loop {
        if let Some(output) = poll_without_clock(call, "loopback progress", &settled).await {
            return Some(output);
        }
        if stop() || start.elapsed() >= limit {
            return None;
        }
        tokio::time::advance(TICK).await;
    }
}

/// B-001: one stalled BN must not turn another BN's 200 into `OperationTimeout`.
///
/// BN-A answers `POST /eth/v2/beacon/pool/attestations` after a short delay.
/// BN-B delays that publish past the attestation budget. The call returns `Ok`
/// before the budget, and the drain records BN-A's success and BN-B's timeout.
///
/// The clock is paused, and only the test moves it, so a stalled runner cannot
/// spend the budget (#1277). Before each tick, both requests are at their stubs,
/// and after BN-A's delay its success is recorded.
#[tokio::test(flavor = "current_thread")]
async fn submit_attestation_returns_ok_before_budget_when_peer_hangs() {
    tokio::time::pause();
    let budget = Duration::from_millis(200);
    let answer = Duration::from_millis(10);
    let hang = Duration::from_millis(800);
    assert!(answer < budget && hang > budget);

    let bn_a = paused_stub(200, "[]", answer).await;
    let bn_b = paused_stub(200, "[]", hang).await;
    let mut config = BnManagerConfig::new(vec![bn_a.uri.clone(), bn_b.uri.clone()]);
    config.broadcast_topics.attestations = true;
    let manager = BnManager::for_test(config).unwrap().with_operation_timeouts(OperationTimeouts {
        attestation_submit: budget,
        ..OperationTimeouts::default()
    });
    let bn_a_success = || trackers_now(&manager).is_some_and(|t| t[0].0.is_some() && t[0].1 == 0.0);
    let bn_b_error = || trackers_now(&manager).is_some_and(|t| t[1].1 == 1.0);

    let start = tokio::time::Instant::now();
    let attestations = VersionedAttestation::Electra(vec![]);
    let call = manager.submit_attestation(&attestations);
    tokio::pin!(call);
    let settled = || {
        reached(&bn_a.hits) && reached(&bn_b.hits) && (!reached(&bn_a.answers) || bn_a_success())
    };
    let ended = tick_until(&mut call, start, hang, settled, || false).await;
    let elapsed = start.elapsed();
    assert!(
        elapsed < budget,
        "submit_attestation returned in {elapsed:?}, which is not before the {budget:?} budget"
    );
    let result = ended.expect("a call that ended before the budget has an output");
    assert!(result.is_ok(), "BN-A's 200 must win while BN-B is still hanging, got {result:?}");

    let mut idle = std::future::pending::<()>();
    let recorded = || bn_a_success() && bn_b_error();
    tick_until(&mut idle, start, hang, || reached(&bn_b.hits), recorded).await;
    let scores = manager.health_scores().await;
    assert!(
        scores[0].latency_ms > 0.0 && scores[0].error_rate == 0.0 && scores[1].error_rate == 1.0,
        "drain did not record BN-A success and BN-B error before BN-B's answer at {hang:?}: {scores:?}"
    );

    let trackers = manager.health_trackers().read().await;
    assert!(
        trackers[0].latency_ema_ms().is_some() && trackers[0].error_rate() == 0.0,
        "BN-A must hold a success"
    );
    assert!(trackers[1].error_rate() > 0.0, "BN-B's timeout must count as an error");
}

/// Broadcast topics on: every budgeted operation returns at its attempt budget
/// (or one tick later), not at the backstop (budget + 250 ms) and not when the
/// hanging BN finally answers.
///
/// The clock is paused, and only the test moves it, so a stalled runner adds
/// no elapsed time (#1277). Each stub holds its answer for the hang on that
/// clock, so no answer can come before the limit. A slow loopback can only
/// make a request reach its stub later, and thus answer later.
#[tokio::test(flavor = "current_thread")]
async fn every_operation_with_broadcast_on_returns_within_backstop() {
    tokio::time::pause();
    let budget = Duration::from_millis(200);
    let hang = Duration::from_millis(800);
    let backstop = Duration::from_millis(250);
    assert!(hang > budget + backstop, "a missing per-BN bound must be able to fail this test");
    assert_eq!(BUDGETED_OPERATIONS.len(), 13);

    let mut endpoints = Vec::new();
    for _ in 0..2 {
        endpoints.push(paused_stub(200, "{}", hang).await.uri);
    }
    let manager = fleet_manager(endpoints, budget, true);
    for op in BUDGETED_OPERATIONS {
        let start = tokio::time::Instant::now();
        let call = (op.invoke)(&manager);
        tokio::pin!(call);
        let ended = tick_until(&mut call, start, budget + backstop + TICK, || true, || false).await;
        let elapsed = start.elapsed();
        assert!(
            (budget..=budget + TICK).contains(&elapsed),
            "{} elapsed {elapsed:?}, not at the attempt budget {budget:?} (+{TICK:?}); the backstop is budget + 250 ms ({:?})",
            op.op_name,
            budget + backstop
        );
        let result = ended.expect("a call that ended at the budget has an output");
        assert!(result.is_err(), "{} must fail while every BN hangs, got {result:?}", op.op_name);
    }
}
