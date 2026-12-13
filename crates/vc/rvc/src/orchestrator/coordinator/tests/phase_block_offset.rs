//! ARCH-7a / M2: `rvc_slot_phase_block_start_offset_ms` histogram.

use super::*;
use metrics::definitions::{
    slot_phase_cache, slot_phase_offset, RVC_SLOT_PHASE_BLOCK_START_OFFSET_MS,
    RVC_SLOT_PHASE_OFFSET_MS,
};

fn phase_offset_count(phase: &str) -> u64 {
    RVC_SLOT_PHASE_OFFSET_MS.with_label_values(&[phase]).get_sample_count()
}

/// Deps over a `MockBeaconNodeClient` with no duties, so `run()` makes no
/// socket call and paused time ends each wait at once.
fn mock_beacon_deps(
    clock: Arc<MockSlotClock>,
) -> OrchestratorDeps<MockSlotClock, MockSubmitter, MockBlockBeacon> {
    let beacon = Arc::new(bn_manager::MockBeaconNodeClient::new());
    let duty_tracker = Arc::new(DutyTracker::for_test(beacon.clone(), Vec::new()));
    let composite = Arc::new(CompositeSigner::new(LocalSigner::new(KeyManager::new())));
    let slashing_db = Arc::new(SlashingDb::open_in_memory().unwrap());
    let signer =
        Arc::new(SignerService::for_test(composite, slashing_db).with_enablement(always_enabled()));
    let propagator = Arc::new(Propagator::for_test(Arc::new(MockSubmitter::new())));
    OrchestratorDeps::for_test(
        clock,
        duty_tracker,
        signer,
        propagator,
        beacon,
        create_mock_block_beacon(),
        None,
        create_mock_validator_store(),
        create_test_config().with_timeouts(fast_timeouts()),
        Arc::new(parking_lot::RwLock::new(HashMap::new())),
    )
}

/// `rvc_slot_phase_block_start_offset_ms` as (count, sum), per `cache` label:
/// this thread's mirror and the process-global series.
#[derive(Clone, Copy)]
struct BlockStartOffsets {
    cold: (u64, f64),
    warm: (u64, f64),
    cold_series: (u64, f64),
    warm_series: (u64, f64),
}

impl BlockStartOffsets {
    fn now() -> Self {
        let series = |cache: &str| {
            let histogram = RVC_SLOT_PHASE_BLOCK_START_OFFSET_MS.with_label_values(&[cache]);
            (histogram.get_sample_count(), histogram.get_sample_sum())
        };
        Self {
            cold: crate::test_metrics::block_start_cold(),
            warm: crate::test_metrics::block_start_warm(),
            cold_series: series(slot_phase_cache::COLD),
            warm_series: series(slot_phase_cache::WARM),
        }
    }

    /// The samples added since `before`. The series must hold at least this
    /// thread's samples: other tests in this process can only add to it.
    fn added_since(before: Self) -> Self {
        let now = Self::now();
        let delta = |b: (u64, f64), a: (u64, f64)| (a.0 - b.0, a.1 - b.1);
        let added = Self {
            cold: delta(before.cold, now.cold),
            warm: delta(before.warm, now.warm),
            cold_series: delta(before.cold_series, now.cold_series),
            warm_series: delta(before.warm_series, now.warm_series),
        };
        for (label, mirror, series) in
            [("cold", added.cold, added.cold_series), ("warm", added.warm, added.warm_series)]
        {
            assert!(
                series.0 >= mirror.0 && series.1 >= mirror.1,
                "cache={label}: the series added {series:?}, this thread {mirror:?}"
            );
        }
        added
    }
}

/// Drive one slot through `run()` and assert the M2 histogram records a sample.
/// Paused clock: the slot is read 9000 ms after its start.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn test_slot_phase_block_start_offset_is_recorded_each_slot() {
    let _guard = m2_metric_lock().await;

    let clock = Arc::new(MockSlotClock::new(TEST_GENESIS_TIME, Duration::from_secs(12), 32));
    // Non-boundary slot; past 2/3 so phase waits are zero.
    clock.set_slot(65);
    clock.advance_time(9);

    let (mut orchestrator, handle) = DutyOrchestrator::new(mock_beacon_deps(clock));
    let before = BlockStartOffsets::now();

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(800)).await;
        handle.shutdown();
    });

    let _ = orchestrator.run().await;

    let added = BlockStartOffsets::added_since(before);
    assert_eq!(added.cold, (1, 9000.0), "the first slot after boot is one cache=cold sample");
    assert_eq!(added.warm, (0, 0.0), "the first slot after boot is not cache=warm");
}

/// The t=0 parent-header delay appears in the cold block-start sample
/// (instrument credibility). Paused clock: the delay is the mock's virtual
/// sleep, and the sample is read from this thread's mirror.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn test_offset_reflects_pre_proposal_work() {
    use bn_manager::MockMethod;

    let _guard = m2_metric_lock().await;

    let delay = Duration::from_secs(2);
    let clock = Arc::new(MockSlotClock::new(TEST_GENESIS_TIME, Duration::from_secs(12), 32));
    let slot = 65u64;
    clock.set_slot_with_offset_ms(slot, 0);

    let beacon = Arc::new(
        bn_manager::MockBeaconNodeClient::new()
            .with_slot_aware_block_root(slot, &[], |_| format!("0x{}", "01".repeat(32)))
            .with_method_delay(MockMethod::GetBlockHeader, delay)
            .with_method_delay(MockMethod::GetBlockRoot, delay),
    );
    let duty_tracker = Arc::new(DutyTracker::for_test(beacon.clone(), Vec::new()));
    let composite = Arc::new(CompositeSigner::new(LocalSigner::new(KeyManager::new())));
    let slashing_db = Arc::new(SlashingDb::open_in_memory().unwrap());
    let signer =
        Arc::new(SignerService::for_test(composite, slashing_db).with_enablement(always_enabled()));
    let propagator = Arc::new(Propagator::for_test(Arc::new(MockSubmitter::new())));

    let (mut orchestrator, handle) = DutyOrchestrator::new(OrchestratorDeps::for_test(
        clock,
        duty_tracker,
        signer,
        propagator,
        beacon,
        create_mock_block_beacon(),
        None,
        create_mock_validator_store(),
        create_test_config()
            .with_timeouts(fast_timeouts())
            // Each parent lookup step may use 3 s of 20 s, more than the delay.
            .with_pre_proposal_deadline(Duration::from_secs(20))
            .with_cold_proposer_fetch_deadline(Duration::ZERO),
        Arc::new(parking_lot::RwLock::new(HashMap::new())),
    ));

    let (cold_count_before, cold_sum_before) = crate::test_metrics::block_start_cold();
    let (recorded_tx, recorded_rx) = std::sync::mpsc::channel();
    testing_set_phase_block_recorded(Some(recorded_tx));
    tokio::select! {
        biased;
        _ = orchestrator.run() => {}
        () = async {
            // Paused sleeps let the clock reach the mock's delay.
            let recorded = tokio::time::timeout(Duration::from_secs(12), async {
                while recorded_rx.try_recv().is_err() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await;
            assert!(recorded.is_ok(), "phase=block was not recorded within one slot");
            handle.shutdown();
            std::future::pending::<()>().await;
        } => {}
    }
    testing_set_phase_block_recorded(None);

    let (cold_count, cold_sum) = crate::test_metrics::block_start_cold();
    assert_eq!(cold_count - cold_count_before, 1, "the post-boot slot records one cold sample");
    let sample = cold_sum - cold_sum_before;
    assert_eq!(
        sample,
        delay.as_millis() as f64,
        "the cold sample is the parent-header delay D={}ms, got {sample}ms",
        delay.as_millis()
    );
}

/// After a key_gen invalidation the next slot's offset is labelled `cache=cold`.
/// Paused clock: slots 65, 66 and 67 are each read 9000 ms after their start.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn test_offset_labels_cold_after_key_gen_invalidation() {
    let _guard = m2_metric_lock().await;

    let clock = Arc::new(MockSlotClock::new(TEST_GENESIS_TIME, Duration::from_secs(12), 32));
    clock.set_slot(65);
    clock.advance_time(9);

    let (key_gen_tx, key_gen_rx) = watch::channel(0u64);
    let (mut orchestrator, handle) =
        DutyOrchestrator::new(OrchestratorDeps { key_gen_rx, ..mock_beacon_deps(clock.clone()) });

    // Drain the initial watch "changed" so only a real bump re-marks cold via key_gen.
    orchestrator.apply_key_gen_cache_invalidation().await;
    // Boot flag is still cold until the first offset sample; first slot → cold.
    let before = BlockStartOffsets::now();

    let clock_adv = clock.clone();
    tokio::spawn(async move {
        // Slot 65 (cold / post-boot). time_until next = 3 s after advance_time(9).
        tokio::time::sleep(Duration::from_millis(500)).await;
        clock_adv.set_slot(66);
        clock_adv.advance_time(9);

        // Slot 66 (warm) runs at 3 s; the next slot comes at 6 s.
        tokio::time::sleep(Duration::from_millis(3500)).await;
        key_gen_tx.send_modify(|gen| *gen += 1);
        clock_adv.set_slot(67);
        clock_adv.advance_time(9);

        // Slot 67 (cold / post-key_gen) runs at 6 s.
        tokio::time::sleep(Duration::from_millis(3500)).await;
        handle.shutdown();
    });

    let _ = orchestrator.run().await;

    let added = BlockStartOffsets::added_since(before);
    assert_eq!(added.cold, (2, 18_000.0), "the post-boot and post-key_gen slots are cache=cold");
    assert_eq!(added.warm, (1, 9_000.0), "the steady-state slot is cache=warm");
}

/// Anchor captured 600 ms into the slot. The histogram must observe that
/// offset; a whole-second clock read records 0.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn phase_block_start_offset_reports_the_true_offset() {
    let _guard = m2_metric_lock().await;

    let clock = Arc::new(MockSlotClock::new(TEST_GENESIS_TIME, Duration::from_secs(12), 32));
    let slot = 65u64;
    clock.set_slot_with_offset_ms(slot, 0);
    clock.advance_ms(600);

    let beacon = Arc::new(bn_manager::MockBeaconNodeClient::new());
    let duty_tracker = Arc::new(DutyTracker::for_test(beacon.clone(), Vec::new()));
    let composite = Arc::new(CompositeSigner::new(LocalSigner::new(KeyManager::new())));
    let slashing_db = Arc::new(SlashingDb::open_in_memory().unwrap());
    let signer =
        Arc::new(SignerService::for_test(composite, slashing_db).with_enablement(always_enabled()));
    let propagator = Arc::new(Propagator::for_test(Arc::new(MockSubmitter::new())));

    let (mut orchestrator, handle) = DutyOrchestrator::new(OrchestratorDeps::for_test(
        clock,
        duty_tracker,
        signer,
        propagator,
        beacon,
        create_mock_block_beacon(),
        None,
        create_mock_validator_store(),
        create_test_config()
            .with_timeouts(fast_timeouts())
            .with_pre_proposal_deadline(Duration::ZERO)
            .with_cold_proposer_fetch_deadline(Duration::ZERO),
        Arc::new(parking_lot::RwLock::new(HashMap::new())),
    ));

    let (cold_count_before, cold_sum_before) = crate::test_metrics::block_start_cold();
    let (block_count_before, block_sum_before) = crate::test_metrics::phase_block();

    let (recorded_tx, recorded_rx) = std::sync::mpsc::channel();
    testing_set_phase_block_recorded(Some(recorded_tx));
    tokio::select! {
        biased;
        _ = orchestrator.run() => {}
        () = async {
            // `start_paused` does not wake `spawn_blocking`. Poll the signal.
            // Wall time only: a paused sleep here would move the slot clock.
            let wall_deadline = std::time::Instant::now() + Duration::from_secs(30);
            loop {
                match recorded_rx.try_recv() {
                    Ok(()) => break,
                    Err(std::sync::mpsc::TryRecvError::Empty) => {
                        if std::time::Instant::now() >= wall_deadline {
                            panic!("phase=block was not recorded within 30s");
                        }
                        tokio::task::yield_now().await;
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        panic!("phase=block was not recorded");
                    }
                }
            }
            handle.shutdown();
            std::future::pending::<()>().await;
        } => {}
    }
    testing_set_phase_block_recorded(None);

    let (cold_after, cold_sum_after) = crate::test_metrics::block_start_cold();
    let cold_added = cold_after - cold_count_before;
    let sum_delta = cold_sum_after - cold_sum_before;
    assert!(cold_added >= 1, "post-boot slot must record cache=cold, added {cold_added}");
    let observed = sum_delta / cold_added as f64;
    assert!(
        (550.0..=650.0).contains(&observed),
        "anchor at +600 ms must observe about 600, got {observed} \
         (sum_delta={sum_delta}, cold_added={cold_added})"
    );

    let (block_after, block_sum_after) = crate::test_metrics::phase_block();
    let block_added = block_after - block_count_before;
    let block_sum = block_sum_after - block_sum_before;
    assert!(block_added >= 1, "phase=block must be recorded, added {block_added}");
    let block_observed = block_sum / block_added as f64;
    assert!(
        (550.0..=650.0).contains(&block_observed),
        "rvc_slot_phase_offset_ms{{phase=block}} must observe about 600, got {block_observed}"
    );
}

/// Soft deprecation (AQ-7 / #611): both the deprecated block-start family and
/// `rvc_slot_phase_offset_ms{phase="block"}` must still record on a block phase.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn block_phase_still_records_deprecated_and_labelled_offset_families() {
    let _guard = m2_metric_lock().await;

    let clock = Arc::new(MockSlotClock::new(TEST_GENESIS_TIME, Duration::from_secs(12), 32));
    let slot = 65u64;
    clock.set_slot_with_offset_ms(slot, 0);
    clock.advance_ms(600);

    let beacon = Arc::new(bn_manager::MockBeaconNodeClient::new());
    let duty_tracker = Arc::new(DutyTracker::for_test(beacon.clone(), Vec::new()));
    let composite = Arc::new(CompositeSigner::new(LocalSigner::new(KeyManager::new())));
    let slashing_db = Arc::new(SlashingDb::open_in_memory().unwrap());
    let signer =
        Arc::new(SignerService::for_test(composite, slashing_db).with_enablement(always_enabled()));
    let propagator = Arc::new(Propagator::for_test(Arc::new(MockSubmitter::new())));

    let (mut orchestrator, handle) = DutyOrchestrator::new(OrchestratorDeps::for_test(
        clock,
        duty_tracker,
        signer,
        propagator,
        beacon,
        create_mock_block_beacon(),
        None,
        create_mock_validator_store(),
        create_test_config()
            .with_timeouts(fast_timeouts())
            .with_pre_proposal_deadline(Duration::ZERO)
            .with_cold_proposer_fetch_deadline(Duration::ZERO),
        Arc::new(parking_lot::RwLock::new(HashMap::new())),
    ));

    let deprecated_before = crate::test_metrics::block_start_cold();
    let labelled_before = crate::test_metrics::phase_block();

    tokio::select! {
        biased;
        _ = orchestrator.run() => {}
        () = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            handle.shutdown();
            std::future::pending::<()>().await;
        } => {}
    }

    let added = |before: (u64, f64), after: (u64, f64)| (after.0 - before.0, after.1 - before.1);
    let deprecated = added(deprecated_before, crate::test_metrics::block_start_cold());
    let labelled = added(labelled_before, crate::test_metrics::phase_block());
    assert_eq!(deprecated, (1, 600.0), "one slot, 600 ms after its start");
    assert_eq!(labelled, deprecated, "both families record the same sample");
}

/// Every `rvc_slot_phase_offset_ms` phase label is recorded when that phase fires.
/// Gloas is required so payload attestation runs.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn slot_phase_offset_ms_records_every_phase_label() {
    let _guard = m2_metric_lock().await;

    let clock = Arc::new(MockSlotClock::new(TEST_GENESIS_TIME, Duration::from_secs(12), 32));
    // Epoch 70 is the test schedule's Gloas activation.
    let slot = 70 * 32;
    clock.set_slot_with_offset_ms(slot, 0);
    clock.advance_ms(600);

    let beacon = Arc::new(bn_manager::MockBeaconNodeClient::new());
    let duty_tracker = Arc::new(DutyTracker::for_test(beacon.clone(), Vec::new()));
    let composite = Arc::new(CompositeSigner::new(LocalSigner::new(KeyManager::new())));
    let slashing_db = Arc::new(SlashingDb::open_in_memory().unwrap());
    let signer =
        Arc::new(SignerService::for_test(composite, slashing_db).with_enablement(always_enabled()));
    let propagator = Arc::new(Propagator::for_test(Arc::new(MockSubmitter::new())));

    let (mut orchestrator, handle) = DutyOrchestrator::new(OrchestratorDeps::for_test(
        clock,
        duty_tracker,
        signer,
        propagator,
        beacon,
        create_mock_block_beacon(),
        None,
        create_mock_validator_store(),
        create_test_config()
            .with_timeouts(fast_timeouts())
            .with_pre_proposal_deadline(Duration::ZERO)
            .with_cold_proposer_fetch_deadline(Duration::ZERO),
        Arc::new(parking_lot::RwLock::new(HashMap::new())),
    ));

    let before: Vec<u64> =
        slot_phase_offset::ALL.iter().map(|phase| phase_offset_count(phase)).collect();

    tokio::select! {
        biased;
        _ = orchestrator.run() => {}
        () = async {
            // Payload attestation is due at 9000 ms from the true start
            // (8400 ms after a 600 ms wake). Shut down after it fires and
            // before the inter-slot wait.
            tokio::time::sleep(Duration::from_millis(8_600)).await;
            handle.shutdown();
            std::future::pending::<()>().await;
        } => {}
    }

    for (phase, before_count) in slot_phase_offset::ALL.iter().zip(before) {
        let added = phase_offset_count(phase) - before_count;
        assert!(added >= 1, "phase={phase} must be recorded when it fires, added {added}");
    }
}
