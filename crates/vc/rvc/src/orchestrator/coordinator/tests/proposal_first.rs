//! ARCH-3i: proposal-first slot ordering.

use super::*;
use beacon::{
    AttestationData, AttesterDuty, Checkpoint, DependentRootResponse, ExecutionOptimisticResponse,
    ProposerDuty,
};
use block_service::{BeaconBlockClient, BlockServiceError, BuilderConfig, ProduceBlockResponse};
use bn_manager::{MockBeaconNodeClient, MockMethod};
use eth_types::{SignedBeaconBlock, SignedBlindedBeaconBlock, SyncCommitteeDuty};
use parking_lot::Mutex as ParkingMutex;
use timing::SLOTS_PER_EPOCH;
use tracing::span::Id;
use tracing_subscriber::layer::SubscriberExt;
use validator_store::{BlockSelectionMode, ValidatorConfig};
use wiremock::matchers::{method, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ZERO_DEPENDENT: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
const PARENT_HEX: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

/// BN / produce call names recorded for ordering assertions.
const PRODUCE_BLOCK: &str = "produceBlock";
const GET_ATTESTER_DUTIES: &str = "get_attester_duties";

type CallLog = Arc<ParkingMutex<Vec<&'static str>>>;

struct RecordingBlockBeacon {
    validator_index: u64,
    log: CallLog,
    produce_calls: Arc<AtomicUsize>,
    published: Arc<AtomicUsize>,
}

impl RecordingBlockBeacon {
    fn new(validator_index: u64, log: CallLog) -> Self {
        Self {
            validator_index,
            log,
            produce_calls: Arc::new(AtomicUsize::new(0)),
            published: Arc::new(AtomicUsize::new(0)),
        }
    }
}

#[async_trait]
impl BeaconBlockClient for RecordingBlockBeacon {
    fn duty_fence(&self) -> Result<beacon::DutyFence, block_service::BlockServiceError> {
        Ok(beacon::DutyFence::open())
    }

    async fn produce_block_v3(
        &self,
        slot: Slot,
        _randao_reveal: &str,
        _graffiti: Option<&str>,
        _builder_boost_factor: Option<u64>,
    ) -> Result<ProduceBlockResponse, BlockServiceError> {
        self.log.lock().push(PRODUCE_BLOCK);
        self.produce_calls.fetch_add(1, Ordering::SeqCst);
        let mut block = eth_types::external_vector_deneb_block();
        block.slot = slot;
        block.proposer_index = self.validator_index;
        Ok(ProduceBlockResponse {
            data: serde_json::json!({ "block": block, "kzg_proofs": [], "blobs": [] }),
            is_blinded: false,
            consensus_version: "deneb".to_string(),
            execution_payload_value: Some("0".to_string()),
            is_ssz: false,
            ssz_bytes: None,
            payload_included: false,
            builder_url: None,
            consensus_block_value: None,
            candidate_memo: beacon::CandidateMemo::arc(),
        })
    }

    async fn produce_block_v4(
        &self,
        _slot: Slot,
        _randao_reveal: &str,
        _graffiti: Option<&str>,
        _builder_config: &BuilderConfig,
    ) -> Result<ProduceBlockResponse, BlockServiceError> {
        Err(BlockServiceError::Beacon("produce_block_v4 not configured".to_string()))
    }

    async fn publish_block(
        &self,
        _signed_block: &SignedBeaconBlock,
        _consensus_version: &str,
        _builder_url: Option<&str>,
    ) -> Result<(), BlockServiceError> {
        self.published.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn publish_block_contents(
        &self,
        _contents: &eth_types::SignedBlockContentsJson,
        _consensus_version: &str,
        _builder_url: Option<&str>,
    ) -> Result<(), BlockServiceError> {
        self.published.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn publish_blinded_block(
        &self,
        _signed_block: &SignedBlindedBeaconBlock,
        _consensus_version: &str,
    ) -> Result<(), BlockServiceError> {
        self.published.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn publish_block_ssz(
        &self,
        _ssz_bytes: &[u8],
        _consensus_version: &str,
        _is_blinded: bool,
        _builder_url: Option<&str>,
    ) -> Result<(), BlockServiceError> {
        self.published.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn publish_execution_payload_envelope(
        &self,
        _signed_envelope: &block_service::WireBody,
        _blobs: &block_service::WireBody,
        _kzg_proofs: &block_service::WireBody,
        _consensus_version: &str,
        _broadcast_validation: Option<&str>,
    ) -> Result<(), BlockServiceError> {
        Ok(())
    }

    async fn produce_block_v3_for_duty(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        _duty: block_service::ProduceDuty,
    ) -> Result<block_service::ProduceBlockResponse, block_service::BlockServiceError> {
        self.produce_block_v3(slot, randao_reveal, graffiti, builder_boost_factor).await
    }

    async fn produce_block_v3_ranked(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        _duty: Option<block_service::ProduceDuty>,
    ) -> Result<Vec<block_service::RankedBlock>, block_service::BlockServiceError> {
        let response =
            self.produce_block_v3(slot, randao_reveal, graffiti, builder_boost_factor).await?;
        Ok(vec![block_service::RankedBlock { bn_index: 0, response }])
    }

    async fn produce_block_v3_ranked_by(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_boost_factor: Option<u64>,
        duty: Option<block_service::ProduceDuty>,
        _deadline: Option<tokio::time::Instant>,
    ) -> Result<Vec<block_service::RankedBlock>, block_service::BlockServiceError> {
        self.produce_block_v3_ranked(slot, randao_reveal, graffiti, builder_boost_factor, duty)
            .await
    }

    async fn produce_block_v4_by(
        &self,
        slot: u64,
        randao_reveal: &str,
        graffiti: Option<&str>,
        builder_config: &block_service::BuilderConfig,
        _duty: Option<block_service::ProduceDuty>,
        _deadline: Option<tokio::time::Instant>,
    ) -> Result<block_service::ProduceBlockResponse, block_service::BlockServiceError> {
        self.produce_block_v4(slot, randao_reveal, graffiti, builder_config).await
    }
}

fn empty_proposer() -> DependentRootResponse<Vec<ProposerDuty>> {
    DependentRootResponse {
        dependent_root: ZERO_DEPENDENT.to_string(),
        execution_optimistic: false,
        data: Vec::new(),
    }
}

struct ProposalFirstParts {
    orchestrator: DutyOrchestrator<MockSlotClock, MockSubmitter, RecordingBlockBeacon>,
    handle: OrchestratorHandle,
    beacon: Arc<MockBeaconNodeClient>,
    block_beacon: Arc<RecordingBlockBeacon>,
    log: CallLog,
}

struct ProposalFirstOpts {
    slot: Slot,
    seed_proposer: bool,
    seed_attester: bool,
    seed_sync: bool,
    /// With `seed_attester`: the attester duty is an aggregator duty, and the
    /// mock holds each `get_aggregate_attestation` call for this long.
    aggregate_hold: Option<Duration>,
}

fn hex_root(byte: u8) -> String {
    format!("0x{}", hex::encode([byte; 32]))
}

/// A committee of one makes the duty an aggregator duty: the selection
/// modulo is then 1.
fn attester_duty(pubkey_hex: &str, slot: Slot, aggregator: bool) -> AttesterDuty {
    AttesterDuty {
        pubkey: pubkey_hex.to_string(),
        validator_index: "1".to_string(),
        committee_index: "0".to_string(),
        committee_length: if aggregator { "1" } else { "128" }.to_string(),
        committees_at_slot: "1".to_string(),
        validator_committee_index: "0".to_string(),
        slot: slot.to_string(),
    }
}

async fn build_proposal_first(opts: ProposalFirstOpts) -> ProposalFirstParts {
    let slot = opts.slot;
    let epoch = slot / SLOTS_PER_EPOCH;
    let seed_attester = opts.seed_attester;

    let secret_key = SecretKey::generate();
    let pubkey = secret_key.public_key();
    let pubkey_hex = format!("0x{}", hex::encode(pubkey.to_bytes()));
    let log: CallLog = Arc::new(ParkingMutex::new(Vec::new()));

    let attester_log = log.clone();
    let attester_body = attester_duty(&pubkey_hex, slot, opts.aggregate_hold.is_some());
    let proposer_hex = pubkey_hex.clone();
    let mock = match opts.aggregate_hold {
        Some(hold) => {
            MockBeaconNodeClient::new().with_method_delay(MockMethod::GetAggregateAttestation, hold)
        }
        None => MockBeaconNodeClient::new(),
    };
    let beacon = Arc::new(
        mock.with_slot_aware_block_root(slot, &[], |_| PARENT_HEX.to_string())
            .with_get_attester_duties(move |_epoch, _indices| {
                attester_log.lock().push(GET_ATTESTER_DUTIES);
                Ok(DependentRootResponse {
                    dependent_root: ZERO_DEPENDENT.to_string(),
                    execution_optimistic: false,
                    data: if seed_attester { vec![attester_body.clone()] } else { Vec::new() },
                })
            })
            .with_get_proposer_duties(move |e| {
                if e == epoch {
                    Ok(DependentRootResponse {
                        dependent_root: ZERO_DEPENDENT.to_string(),
                        execution_optimistic: false,
                        data: vec![ProposerDuty {
                            pubkey: proposer_hex.clone(),
                            validator_index: "1".to_string(),
                            slot: slot.to_string(),
                        }],
                    })
                } else {
                    Ok(empty_proposer())
                }
            })
            .with_post_sync_committee_duties({
                let duty_pk = pubkey.to_bytes();
                move |_epoch, _indices| {
                    Ok(ExecutionOptimisticResponse {
                        execution_optimistic: false,
                        data: vec![SyncCommitteeDuty {
                            pubkey: duty_pk,
                            validator_index: 1,
                            validator_sync_committee_indices: vec![0],
                        }],
                    })
                }
            })
            .with_get_attestation_data(move |_, _| {
                Ok(beacon::DataResponse {
                    data: AttestationData {
                        slot: slot.to_string(),
                        index: "0".to_string(),
                        beacon_block_root: hex_root(0x11),
                        source: Checkpoint { epoch: "1".to_string(), root: hex_root(0x22) },
                        target: Checkpoint { epoch: "2".to_string(), root: hex_root(0x33) },
                    },
                })
            })
            .with_prepare_beacon_proposer(|_p| Ok(()))
            .with_submit_beacon_committee_subscriptions(|_s| Ok(()))
            .with_submit_sync_committee_messages(|_m| Ok(()))
            .with_submit_contribution_and_proofs(|_p| Ok(())),
    );
    let duty_tracker = Arc::new(DutyTracker::for_test(beacon.clone(), vec!["1".to_string()]));

    if opts.seed_proposer {
        duty_tracker.fetch_proposer_duties(epoch).await.unwrap();
    }
    if seed_attester {
        duty_tracker.fetch_duties_for_epoch(epoch).await.unwrap();
    }
    if opts.seed_sync {
        duty_tracker.fetch_sync_committee_duties(epoch).await.unwrap();
    }

    let mut key_manager = KeyManager::new();
    key_manager.insert(secret_key);
    let composite = Arc::new(CompositeSigner::new(LocalSigner::new(key_manager)));
    let slashing_db = Arc::new(SlashingDb::open_in_memory().unwrap());
    let signer =
        Arc::new(SignerService::for_test(composite, slashing_db).with_enablement(always_enabled()));

    let block_beacon = Arc::new(RecordingBlockBeacon::new(1, log.clone()));
    let propagator = Arc::new(Propagator::for_test(Arc::new(MockSubmitter::new())));

    let validator_store = Arc::new(ValidatorStore::new([0xaau8; 20], 30_000_000));
    validator_store.add_validator(ValidatorConfig::new(pubkey.to_bytes())).unwrap();
    validator_store.set_global_block_selection_mode(BlockSelectionMode::ExecutionOnly);

    let mut pubkey_map_inner = HashMap::new();
    pubkey_map_inner.insert(pubkey.to_bytes(), pubkey);
    let pubkey_map = Arc::new(parking_lot::RwLock::new(pubkey_map_inner));

    let clock = Arc::new(MockSlotClock::new(TEST_GENESIS_TIME, Duration::from_secs(12), 32));
    clock.set_slot(slot);
    clock.advance_time(9);

    let (orchestrator, handle) = DutyOrchestrator::new(OrchestratorDeps::for_test(
        clock,
        duty_tracker,
        signer,
        propagator,
        beacon.clone(),
        block_beacon.clone(),
        None,
        validator_store,
        create_test_config().with_timeouts(fast_timeouts()),
        pubkey_map,
    ));

    ProposalFirstParts { orchestrator, handle, beacon, block_beacon, log }
}

fn first_index(log: &[&'static str], name: &str) -> Option<usize> {
    log.iter().position(|n| *n == name)
}

/// One span, in creation order.
#[derive(Clone, Debug)]
struct SpanRecord {
    id: u64,
    name: &'static str,
    /// Parent span name. `None` for a root span.
    parent: Option<&'static str>,
    epoch: Option<u64>,
    /// Virtual time from the layer's start to the span's creation.
    created: Duration,
    closed: bool,
}

struct EpochField(Option<u64>);

impl tracing::field::Visit for EpochField {
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        if field.name() == "epoch" {
            self.0 = Some(value);
        }
    }

    fn record_debug(&mut self, _field: &tracing::field::Field, _value: &dyn std::fmt::Debug) {}
}

/// Spans in creation order, with parent, `epoch`, creation time and close.
struct SpanNames {
    spans: Arc<ParkingMutex<Vec<SpanRecord>>>,
    start: tokio::time::Instant,
}

impl<S> tracing_subscriber::Layer<S> for SpanNames
where
    S: tracing::Subscriber + for<'lookup> tracing_subscriber::registry::LookupSpan<'lookup>,
{
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let parent = if attrs.is_root() {
            None
        } else if let Some(parent) = attrs.parent() {
            ctx.span(parent).map(|span| span.name())
        } else {
            ctx.lookup_current().map(|span| span.name())
        };
        let mut epoch = EpochField(None);
        attrs.record(&mut epoch);
        self.spans.lock().push(SpanRecord {
            id: id.into_u64(),
            name: attrs.metadata().name(),
            parent,
            epoch: epoch.0,
            created: self.start.elapsed(),
            closed: false,
        });
    }

    fn on_close(&self, id: Id, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        let id = id.into_u64();
        if let Some(record) = self.spans.lock().iter_mut().rev().find(|r| r.id == id && !r.closed) {
            record.closed = true;
        }
    }
}

const EPOCH_BOUNDARY: &str = "epoch.boundary";

/// What [`drive_boundary_opts`] saw.
struct BoundaryRun {
    spans: Vec<SpanRecord>,
    /// The aggregate deadline: the last phase of a pre-Gloas slot.
    aggregate_due: Duration,
    /// The instant that `SpanRecord::created` counts from.
    start: tokio::time::Instant,
    beacon: Arc<MockBeaconNodeClient>,
}

/// Boots at the start of `slot` with the runner task spawned beside `run`,
/// and stops once a runner pass has closed, or after one slot of virtual time.
///
/// Also returns the aggregate deadline: the last phase of a pre-Gloas slot.
async fn drive_boundary(slot: Slot) -> (Vec<SpanRecord>, Duration) {
    let run = drive_boundary_opts(ProposalFirstOpts {
        slot,
        seed_proposer: true,
        seed_attester: false,
        seed_sync: true,
        aggregate_hold: None,
    })
    .await;
    (run.spans, run.aggregate_due)
}

/// [`drive_boundary`] over `opts`.
async fn drive_boundary_opts(opts: ProposalFirstOpts) -> BoundaryRun {
    let slot = opts.slot;
    let parts = build_proposal_first(opts).await;
    let beacon = parts.beacon;
    let handle = parts.handle;
    let mut orchestrator = parts.orchestrator;
    // From the slot start the phases wait, so a pass that started before
    // them would be created before the aggregate deadline.
    orchestrator.clock.set_slot(slot);
    let slot_ms = orchestrator.clock.slot_duration().as_millis() as u64;
    let fork = ForkName::from_epoch(slot / SLOTS_PER_EPOCH, &orchestrator.config.fork_schedule);
    let aggregate_bps = orchestrator.config.deadline_schedule.for_fork(fork).aggregate;
    let aggregate_due = Duration::from_millis(timing::due_ms(aggregate_bps, slot_ms));

    let spans = Arc::new(ParkingMutex::new(Vec::new()));
    let start = tokio::time::Instant::now();
    let layer = SpanNames { spans: spans.clone(), start };
    let subscriber = tracing_subscriber::registry::Registry::default().with(layer);
    let _guard = tracing::subscriber::set_default(subscriber);

    let runner = tokio::spawn(orchestrator.take_epoch_boundary_runner().expect("runner").run());
    let run = tokio::spawn(async move { orchestrator.run().await });
    let pass_closed =
        |spans: &[SpanRecord]| spans.iter().any(|s| s.name == EPOCH_BOUNDARY && s.closed);
    // A sleep, not `advance`: the paused clock then auto-advances only while
    // no `spawn_blocking` task (a slashable sign) runs, so the slot clock
    // does not pass the deadlines during wall-clock work.
    let mut waited_ms = 0u64;
    while !pass_closed(&spans.lock()) && waited_ms < slot_ms {
        waited_ms += 10;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    handle.shutdown();
    let result = run.await.expect("run task");
    assert!(result.is_ok(), "shutdown ends the slot loop: {result:?}");
    runner.await.expect("runner task");
    let recorded = spans.lock().clone();
    BoundaryRun { spans: recorded, aggregate_due, start, beacon }
}

/// `produceBlock` must be entered before the first `get_attester_duties`.
///
/// RED at HEAD: `fetch_epoch_duties` runs unconditionally before
/// `maybe_propose_block`.
#[tokio::test(flavor = "current_thread")]
async fn test_proposal_is_attempted_before_any_epoch_duty_fetch() {
    let _metrics = m2_metric_lock().await;
    let parts = build_proposal_first(ProposalFirstOpts {
        slot: 65,
        seed_proposer: true,
        seed_attester: false,
        seed_sync: true,
        aggregate_hold: None,
    })
    .await;
    let log = parts.log.clone();
    let handle = parts.handle;
    let mut orchestrator = parts.orchestrator;

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(800)).await;
        handle.shutdown();
    });
    let _ = orchestrator.run().await;

    let recorded = log.lock().clone();
    let produce_at = first_index(&recorded, PRODUCE_BLOCK)
        .expect("produceBlock-path must be entered when a proposer duty is cached");
    let attester_at = first_index(&recorded, GET_ATTESTER_DUTIES)
        .expect("get_attester_duties must still run (moved to the post-duty window)");
    assert!(
        produce_at < attester_at,
        "produceBlock must precede the first get_attester_duties; order={recorded:?}"
    );
}

/// A stalled epoch duty fetch must not block proposal (single-fetch proof).
///
/// RED at HEAD: the first `fetch_epoch_duties` waits out the stall before
/// `maybe_propose_block`.
#[tokio::test(flavor = "current_thread")]
async fn test_proposal_still_happens_when_duty_fetches_stall() {
    let _metrics = m2_metric_lock().await;
    use wiremock::matchers::path;

    let slot = 65u64;
    let epoch = slot / SLOTS_PER_EPOCH;
    let mock_server = MockServer::start().await;

    let secret_key = SecretKey::generate();
    let pubkey = secret_key.public_key();
    let pubkey_hex = format!("0x{}", hex::encode(pubkey.to_bytes()));
    let log: CallLog = Arc::new(ParkingMutex::new(Vec::new()));

    let empty_duties = serde_json::json!({
        "dependent_root": ZERO_DEPENDENT,
        "execution_optimistic": false,
        "data": []
    });
    let proposer_body = serde_json::json!({
        "dependent_root": ZERO_DEPENDENT,
        "execution_optimistic": false,
        "data": [{
            "pubkey": pubkey_hex,
            "validator_index": "1",
            "slot": slot.to_string()
        }]
    });

    Mock::given(method("GET"))
        .and(path(format!("/eth/v1/validator/duties/proposer/{epoch}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(&proposer_body))
        .mount(&mock_server)
        .await;
    Mock::given(method("POST"))
        .and(path_regex(r"/eth/v1/validator/duties/attester/.*"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(&empty_duties)
                .set_delay(Duration::from_secs(30)),
        )
        .mount(&mock_server)
        .await;
    Mock::given(method("POST"))
        .and(path_regex(r"/eth/v1/validator/duties/sync/.*"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&empty_duties))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(r"/eth/v1/beacon/blocks/.*/root"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "execution_optimistic": false,
            "data": { "root": PARENT_HEX }
        })))
        .mount(&mock_server)
        .await;

    let beacon_config = BeaconClientConfig::new(mock_server.uri())
        .with_timeout(Duration::from_secs(60))
        .with_max_retries(0);
    let beacon = Arc::new(BeaconClient::for_test(beacon_config).unwrap());
    beacon.hold_admission();
    let duty_tracker = Arc::new(DutyTracker::for_test(beacon.clone(), vec!["1".to_string()]));
    duty_tracker.fetch_proposer_duties(epoch).await.unwrap();

    let mut key_manager = KeyManager::new();
    key_manager.insert(secret_key);
    let composite = Arc::new(CompositeSigner::new(LocalSigner::new(key_manager)));
    let slashing_db = Arc::new(SlashingDb::open_in_memory().unwrap());
    let signer =
        Arc::new(SignerService::for_test(composite, slashing_db).with_enablement(always_enabled()));

    let block_beacon = Arc::new(RecordingBlockBeacon::new(1, log));
    let produce_calls = block_beacon.produce_calls.clone();
    let published = block_beacon.published.clone();
    let propagator = Arc::new(Propagator::for_test(Arc::new(MockSubmitter::new())));

    let validator_store = Arc::new(ValidatorStore::new([0xaau8; 20], 30_000_000));
    validator_store.add_validator(ValidatorConfig::new(pubkey.to_bytes())).unwrap();
    validator_store.set_global_block_selection_mode(BlockSelectionMode::ExecutionOnly);

    let mut pubkey_map_inner = HashMap::new();
    pubkey_map_inner.insert(pubkey.to_bytes(), pubkey);
    let pubkey_map = Arc::new(parking_lot::RwLock::new(pubkey_map_inner));

    let clock = Arc::new(MockSlotClock::new(TEST_GENESIS_TIME, Duration::from_secs(12), 32));
    clock.set_slot(slot);
    clock.advance_time(9);

    let timeouts = OperationTimeouts { duty_fetch: Duration::from_secs(10), ..fast_timeouts() };
    let (mut orchestrator, handle) = DutyOrchestrator::new(OrchestratorDeps::for_test(
        clock,
        duty_tracker,
        signer,
        propagator,
        beacon,
        block_beacon,
        None,
        validator_store,
        create_test_config().with_timeouts(timeouts),
        pubkey_map,
    ));

    let run = tokio::spawn(async move { orchestrator.run().await });
    let produced = tokio::time::timeout(Duration::from_millis(400), async {
        loop {
            if produce_calls.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_millis(200), run).await;

    assert!(produced.is_ok(), "maybe_propose_block must be entered while duty fetches are stalled");
    assert!(
        published.load(Ordering::SeqCst) > 0,
        "a block must be produced (produce+publish) despite stalled duty fetches"
    );
}

/// Epoch-boundary prep runs on the runner task once the boot slot's phases
/// are done, at any first slot of the epoch.
///
/// A boot at slot 65 (slot 64 was never processed) and a boot at slot 64 each
/// record one root `epoch.boundary` pass for epoch 2. No `epoch.boundary` span
/// is under `slot.process`.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn test_epoch_boundary_prep_runs_in_the_post_duty_window() {
    let _metrics = m2_metric_lock().await;
    for slot in [65, 64] {
        let (spans, aggregate_due) = drive_boundary(slot).await;
        let passes: Vec<&SpanRecord> = spans.iter().filter(|s| s.name == EPOCH_BOUNDARY).collect();
        assert!(
            passes.iter().all(|pass| pass.parent != Some("slot.process")),
            "boot at {slot}: no epoch.boundary under slot.process; passes={passes:?}"
        );
        assert_eq!(passes.len(), 1, "boot at {slot}: one runner pass; spans={spans:?}");
        let pass = passes[0];
        assert_eq!(pass.parent, None, "boot at {slot}: the pass is a root span: {pass:?}");
        assert_eq!(pass.epoch, Some(2), "boot at {slot}: the pass is for epoch 2: {pass:?}");
        assert!(
            pass.created >= aggregate_due,
            "boot at {slot}: the pass starts after the slot's phases \
             (created {:?}, aggregate due {aggregate_due:?})",
            pass.created
        );
    }
}

/// The runner pass waits for the slot's phases to finish, not for their
/// scheduled deadlines. The boot slot has an aggregator duty, and the mock
/// holds the aggregate fetch of the last phase past the aggregate deadline.
/// The pass opens only after the held fetch returns.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn test_epoch_boundary_pass_waits_for_a_held_final_phase() {
    // Below the 200 ms `aggregate_fetch` bound of `fast_timeouts`, so the
    // hold, not the bound, ends the fetch.
    const HOLD: Duration = Duration::from_millis(150);
    let _metrics = m2_metric_lock().await;
    let run = drive_boundary_opts(ProposalFirstOpts {
        slot: 64,
        seed_proposer: true,
        seed_attester: true,
        seed_sync: true,
        aggregate_hold: Some(HOLD),
    })
    .await;

    let held: Vec<Duration> = run
        .beacon
        .call_stamps()
        .iter()
        .filter(|stamp| stamp.method == MockMethod::GetAggregateAttestation)
        .map(|stamp| stamp.at.saturating_duration_since(run.start))
        .collect();
    assert_eq!(held.len(), 1, "the aggregation phase fetches one aggregate: {held:?}");
    let released = held[0] + HOLD;
    assert!(
        released > run.aggregate_due,
        "the hold ends after the aggregate deadline (released {released:?}, due {:?})",
        run.aggregate_due
    );

    let passes: Vec<&SpanRecord> = run.spans.iter().filter(|s| s.name == EPOCH_BOUNDARY).collect();
    assert_eq!(passes.len(), 1, "one runner pass; spans={:?}", run.spans);
    assert!(
        passes[0].created >= released,
        "the pass opens after the held final phase returns \
         (created {:?}, released {released:?})",
        passes[0].created
    );
}

/// Which duties run is unchanged by the reorder — only when they run.
#[tokio::test(flavor = "current_thread")]
async fn test_duties_performed_are_unchanged_by_the_reorder() {
    let _metrics = m2_metric_lock().await;
    let parts = build_proposal_first(ProposalFirstOpts {
        slot: 65,
        seed_proposer: true,
        seed_attester: true,
        seed_sync: true,
        aggregate_hold: None,
    })
    .await;
    let produce_calls = parts.block_beacon.produce_calls.clone();
    let beacon = parts.beacon.clone();
    let handle = parts.handle;
    let mut orchestrator = parts.orchestrator;

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(800)).await;
        handle.shutdown();
    });
    let _ = orchestrator.run().await;

    let mut performed = std::collections::BTreeSet::new();
    if produce_calls.load(Ordering::SeqCst) > 0 {
        performed.insert("proposal");
    }
    if !beacon.get_attestation_data_calls().is_empty() {
        performed.insert("attestation");
    }
    if !beacon.submit_sync_committee_messages_calls().is_empty() {
        performed.insert("sync_message");
    }

    assert_eq!(
        performed,
        ["attestation", "proposal", "sync_message"].into_iter().collect(),
        "the reorder must not change which duties are performed"
    );
}
