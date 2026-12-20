//! Background task that monitors validators for slashing events.

use std::sync::Arc;
use std::time::Duration;

use bn_manager::BeaconNodeClient;
use tracing::{debug, error, info, warn, Instrument};
use validator_store::ValidatorStore;

use crate::bootstrap::executor::{ShutdownTier, TaskExecutor};
use crate::metrics::RvcMetrics;

/// Re-export config-typed enum so callers keep a single definition.
pub use crate::config::SlashedAction;

/// Result of a single slashed-validator check pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlashedOutcome {
    /// No configured shutdown action was taken (including disable-only success).
    NoAction,
    /// A slashed validator was found and the action is [`SlashedAction::Shutdown`].
    ShutdownRequested,
}

/// Epoch interval between slashing checks at the startup-validated slot length.
///
/// A zero or out-of-range duration does not become a zero sleep (that would
/// spin) and does not assume 12 s. It waits a day.
pub fn epoch_check_interval(slot_duration_ms: u64) -> Duration {
    if !(eth_types::MIN_SLOT_DURATION_MS..=eth_types::MAX_SLOT_DURATION_MS)
        .contains(&slot_duration_ms)
    {
        return Duration::from_secs(24 * 60 * 60);
    }
    Duration::from_millis(slot_duration_ms.saturating_mul(eth_types::SLOTS_PER_EPOCH))
}

/// Query enabled validators and apply the configured slashed action.
///
/// Returns [`SlashedOutcome::ShutdownRequested`] when a slashed validator is
/// found and `action` is [`SlashedAction::Shutdown`]; otherwise
/// [`SlashedOutcome::NoAction`]. Beacon errors fail open.
pub async fn check_slashed_validators(
    beacon: &dyn BeaconNodeClient,
    validator_store: Arc<ValidatorStore>,
    action: SlashedAction,
    metrics: &RvcMetrics,
) -> SlashedOutcome {
    if action == SlashedAction::None {
        return SlashedOutcome::NoAction;
    }

    let pubkeys: Vec<String> = validator_store
        .list_enabled_pubkeys()
        .iter()
        .map(|pk| format!("0x{}", hex::encode(pk)))
        .collect();

    if pubkeys.is_empty() {
        debug!("No enabled validators to check for slashing");
        return SlashedOutcome::NoAction;
    }

    let validators = match beacon.get_validators(&pubkeys).await {
        Ok(resp) => resp.data,
        Err(e) => {
            warn!(error = %e, "Failed to query beacon node for validator statuses (fail-open)");
            return SlashedOutcome::NoAction;
        }
    };

    // Publish every slashed key before any persist waits. A wait on the
    // first key must not leave a later slashed key enabled.
    let mut pending = Vec::new();
    for v in &validators {
        if v.status.contains("slashed") {
            error!(
                pubkey = %v.validator.pubkey,
                status = %v.status,
                index = %v.index,
                "SLASHED VALIDATOR DETECTED"
            );

            metrics.validators_slashed.inc();

            match action {
                SlashedAction::DisableOnly => {
                    let pk_hex =
                        v.validator.pubkey.strip_prefix("0x").unwrap_or(&v.validator.pubkey);
                    if let Ok(pk_bytes) = hex::decode(pk_hex) {
                        if let Ok(pk) = <[u8; 48]>::try_from(pk_bytes.as_slice()) {
                            // The live flag becomes false here, before the
                            // persist waits for `save_lock` or a blocking-pool
                            // thread. A failed write still leaves the
                            // validator disabled.
                            if let Some(had_hold) = validator_store.publish_slashed_disable(&pk) {
                                pending.push((pk, had_hold));
                            }
                        }
                    }
                }
                SlashedAction::Shutdown => {
                    error!("Shutting down due to slashed validator detection");
                    return SlashedOutcome::ShutdownRequested;
                }
                SlashedAction::None => unreachable!(),
            }
        }
    }

    for (pk, had_hold) in pending {
        persist_slashed_disable(Arc::clone(&validator_store), pk, had_hold).await;
    }

    SlashedOutcome::NoAction
}

/// Persist a published slashing disable on the blocking pool.
///
/// The file write, its retries, and the disable listener wait for `save_lock`
/// and for the doppelganger `state_lock`. Those waits must not occupy an
/// async worker. A panic in the persist resumes. Any other join failure
/// leaves the validator disabled in memory.
async fn persist_slashed_disable(store: Arc<ValidatorStore>, pk: [u8; 48], had_hold: bool) {
    let pubkey_hex = format!("0x{}", hex::encode(pk));
    match tokio::task::spawn_blocking(move || store.persist_slashed_disable(&pk, had_hold)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            error!(
                error = %e,
                pubkey = %pubkey_hex,
                "failed to persist slashed validator disable; validator remains disabled in memory"
            );
        }
        Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
        Err(err) => {
            error!(
                error = %crate::join_failure::task_failure("slashed disable persist", &err),
                pubkey = %pubkey_hex,
                "failed to persist slashed validator disable; validator remains disabled in memory"
            );
        }
    }
}

/// Register the background epoch-tick slashing monitor on the process executor.
///
/// When a check returns [`SlashedOutcome::ShutdownRequested`], cancels the
/// executor token so the composition root can exit cleanly.
///
/// When `action` is [`SlashedAction::None`], uses [`TaskExecutor::register_opt`]
/// with `None` so no `rvc_tasks_running{task="slashing_monitor"}` series is
/// created (P1-8).
pub fn spawn(
    beacon: Arc<dyn BeaconNodeClient>,
    store: Arc<ValidatorStore>,
    action: SlashedAction,
    executor: &TaskExecutor,
    slot_duration_ms: u64,
    metrics: &RvcMetrics,
) {
    let interval = epoch_check_interval(slot_duration_ms);
    spawn_with_interval(beacon, store, action, executor, interval, metrics);
}

fn spawn_with_interval(
    beacon: Arc<dyn BeaconNodeClient>,
    store: Arc<ValidatorStore>,
    action: SlashedAction,
    executor: &TaskExecutor,
    interval: Duration,
    metrics: &RvcMetrics,
) {
    // P1-8: disabled feature contributes zero registry entries / metric series.
    if action == SlashedAction::None {
        executor.register_opt::<()>("slashing_monitor", ShutdownTier::Background, None);
        return;
    }

    let metrics = metrics.clone();
    let shutdown_token = executor.token();
    // P1-9: Background tier; cooperative cancel via process token.
    executor.spawn("slashing_monitor", ShutdownTier::Background, async move {
        // detached: process-lifetime loop root; the tick is the exported span.
        let loop_span = tracing::info_span!(parent: None, "slashing_monitor");
        loop {
            let tick = tracing::info_span!(parent: None, "slashing_monitor.tick");
            tick.follows_from(&loop_span);
            let stop = async {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = shutdown_token.cancelled() => {
                        debug!("Slashing monitor shutting down");
                        return true;
                    }
                }

                let outcome =
                    check_slashed_validators(beacon.as_ref(), Arc::clone(&store), action, &metrics)
                        .await;

                if outcome == SlashedOutcome::ShutdownRequested {
                    info!("Slashing monitor requested process shutdown");
                    shutdown_token.cancel();
                    return true;
                }
                false
            }
            .instrument(tick)
            .await;
            if stop {
                break;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use beacon::{ValidatorData, ValidatorInfo, ValidatorsResponse};
    use bn_manager::MockBeaconNodeClient;

    fn mock_with_validators(validators: Vec<ValidatorData>) -> MockBeaconNodeClient {
        MockBeaconNodeClient::new().with_get_validators(move |_pubkeys| {
            Ok(ValidatorsResponse { data: validators.clone() })
        })
    }

    fn mock_failing() -> MockBeaconNodeClient {
        MockBeaconNodeClient::new().with_get_validators(|_| {
            Err(beacon::BeaconError::HttpError("mock failure".to_string()))
        })
    }

    fn test_pubkey() -> [u8; 48] {
        let mut pk = [0u8; 48];
        pk[0] = 0xab;
        pk[1] = 0xcd;
        pk
    }

    fn test_pubkey_b() -> [u8; 48] {
        let mut pk = [0u8; 48];
        pk[0] = 0xef;
        pk[1] = 0x01;
        pk
    }

    fn make_validator_data(pubkey: &[u8; 48], status: &str) -> ValidatorData {
        ValidatorData {
            index: "123".to_string(),
            status: status.to_string(),
            validator: ValidatorInfo { pubkey: format!("0x{}", hex::encode(pubkey)) },
        }
    }

    /// [`check_slashed_validators`] with handles on a registry of its own.
    async fn check(
        beacon: &MockBeaconNodeClient,
        store: Arc<ValidatorStore>,
        action: SlashedAction,
    ) -> SlashedOutcome {
        check_slashed_validators(beacon, store, action, &RvcMetrics::for_test()).await
    }

    #[tokio::test]
    async fn test_slashed_validator_disables() {
        let pk = test_pubkey();
        let beacon = mock_with_validators(vec![make_validator_data(&pk, "active_slashed")]);
        let store = Arc::new(ValidatorStore::new([0u8; 20], 100));
        store.add_validator(validator_store::ValidatorConfig::new(pk)).unwrap();

        let outcome = check(&beacon, Arc::clone(&store), SlashedAction::DisableOnly).await;

        assert!(!store.list_enabled_pubkeys().contains(&pk));
        assert_eq!(outcome, SlashedOutcome::NoAction);
    }

    #[tokio::test]
    async fn test_healthy_status_no_action() {
        let pk = test_pubkey();
        let beacon = mock_with_validators(vec![make_validator_data(&pk, "active_ongoing")]);
        let store = Arc::new(ValidatorStore::new([0u8; 20], 100));
        store.add_validator(validator_store::ValidatorConfig::new(pk)).unwrap();

        let outcome = check(&beacon, Arc::clone(&store), SlashedAction::DisableOnly).await;

        assert!(store.list_enabled_pubkeys().contains(&pk));
        assert_eq!(outcome, SlashedOutcome::NoAction);
    }

    #[tokio::test]
    async fn test_beacon_error_fail_open() {
        let pk = test_pubkey();
        let beacon = mock_failing();
        let store = Arc::new(ValidatorStore::new([0u8; 20], 100));
        store.add_validator(validator_store::ValidatorConfig::new(pk)).unwrap();

        let outcome = check(&beacon, Arc::clone(&store), SlashedAction::DisableOnly).await;

        assert!(store.list_enabled_pubkeys().contains(&pk));
        assert_eq!(outcome, SlashedOutcome::NoAction);
    }

    #[tokio::test]
    async fn test_check_slashed_validators_returns_shutdown_requested_for_configured_action() {
        let pk = test_pubkey();
        let beacon = mock_with_validators(vec![make_validator_data(&pk, "exited_slashed")]);
        let store = Arc::new(ValidatorStore::new([0u8; 20], 100));
        store.add_validator(validator_store::ValidatorConfig::new(pk)).unwrap();

        let outcome = check(&beacon, Arc::clone(&store), SlashedAction::Shutdown).await;

        assert_eq!(outcome, SlashedOutcome::ShutdownRequested);
    }

    #[tokio::test]
    async fn test_check_slashed_validators_returns_no_action_when_none_slashed() {
        let pk = test_pubkey();
        let beacon = mock_with_validators(vec![make_validator_data(&pk, "active_ongoing")]);
        let store = Arc::new(ValidatorStore::new([0u8; 20], 100));
        store.add_validator(validator_store::ValidatorConfig::new(pk)).unwrap();

        let outcome = check(&beacon, Arc::clone(&store), SlashedAction::Shutdown).await;

        assert_eq!(outcome, SlashedOutcome::NoAction);
        assert!(store.list_enabled_pubkeys().contains(&pk));
    }

    #[tokio::test]
    async fn test_none_action_no_op() {
        let pk = test_pubkey();
        let beacon = mock_with_validators(vec![make_validator_data(&pk, "active_slashed")]);
        let store = Arc::new(ValidatorStore::new([0u8; 20], 100));
        store.add_validator(validator_store::ValidatorConfig::new(pk)).unwrap();

        let outcome = check(&beacon, Arc::clone(&store), SlashedAction::None).await;

        assert!(store.list_enabled_pubkeys().contains(&pk));
        assert_eq!(outcome, SlashedOutcome::NoAction);
    }

    #[test]
    fn test_slashed_action_from_str() {
        assert_eq!("disable-only".parse::<SlashedAction>().unwrap(), SlashedAction::DisableOnly);
        assert_eq!("shutdown".parse::<SlashedAction>().unwrap(), SlashedAction::Shutdown);
        assert_eq!("none".parse::<SlashedAction>().unwrap(), SlashedAction::None);
        assert!("invalid".parse::<SlashedAction>().is_err());
    }

    #[test]
    fn test_spawn_uses_epoch_tick_from_eth_types_constants() {
        let interval = epoch_check_interval(eth_types::SLOT_DURATION_MS);
        assert_eq!(
            interval,
            Duration::from_millis(
                eth_types::SLOT_DURATION_MS.saturating_mul(eth_types::SLOTS_PER_EPOCH)
            )
        );
        assert_eq!(epoch_check_interval(6_000), Duration::from_secs(192));
        assert_eq!(epoch_check_interval(0), Duration::from_secs(24 * 60 * 60));
        assert_eq!(epoch_check_interval(u64::MAX), Duration::from_secs(24 * 60 * 60));
        // Same numeric value as the pre-ms tree (384 s epoch). A naive
        // `from_secs(SLOT_DURATION_MS * SLOTS_PER_EPOCH)` is 384_000 s.
        assert_eq!(interval, Duration::from_secs(384));
        assert_eq!(interval.as_millis(), 384_000);
        assert_ne!(
            interval,
            Duration::from_secs(
                eth_types::SLOT_DURATION_MS.saturating_mul(eth_types::SLOTS_PER_EPOCH)
            )
        );
        assert_eq!(eth_types::SLOT_DURATION_MS, 12_000);
        assert_eq!(eth_types::SLOTS_PER_EPOCH, 32);
    }

    #[tokio::test]
    async fn test_spawn_cancels_shutdown_token_on_shutdown_requested() {
        use tokio_util::sync::CancellationToken;

        let pk = test_pubkey();
        let beacon = mock_with_validators(vec![make_validator_data(&pk, "active_slashed")]);
        let store = ValidatorStore::new([0u8; 20], 100);
        store.add_validator(validator_store::ValidatorConfig::new(pk)).unwrap();

        let token = CancellationToken::new();
        let (exec, _rx) = TaskExecutor::for_test(token.clone());
        spawn_with_interval(
            Arc::new(beacon),
            Arc::new(store),
            SlashedAction::Shutdown,
            &exec,
            Duration::from_millis(5),
            &RvcMetrics::for_test(),
        );

        // Wait until the monitor cancels the token (or time out).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !token.is_cancelled() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }

        assert!(token.is_cancelled(), "spawn must cancel shutdown token on ShutdownRequested");
        let _ = exec.shutdown(crate::bootstrap::executor::TierBudget::default()).await;
    }

    #[tokio::test]
    async fn test_spawn_exits_when_shutdown_token_cancelled_externally() {
        use tokio_util::sync::CancellationToken;

        let pk = test_pubkey();
        let beacon = mock_with_validators(vec![make_validator_data(&pk, "active_ongoing")]);
        let store = ValidatorStore::new([0u8; 20], 100);
        store.add_validator(validator_store::ValidatorConfig::new(pk)).unwrap();

        let token = CancellationToken::new();
        let (exec, _rx) = TaskExecutor::for_test(token.clone());
        spawn_with_interval(
            Arc::new(beacon),
            Arc::new(store),
            SlashedAction::DisableOnly,
            &exec,
            Duration::from_secs(3600),
            &RvcMetrics::for_test(),
        );

        token.cancel();
        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            exec.shutdown(crate::bootstrap::executor::TierBudget::default()),
        )
        .await
        .expect("slashing monitor task should exit promptly on token cancel");
        assert!(
            outcome.joined.contains(&"slashing_monitor")
                || outcome.aborted.contains(&"slashing_monitor"),
            "slashing_monitor must finish after external cancel"
        );
    }

    /// ARCH-2g P1-8: disabled slashing monitor registers no task.
    #[tokio::test]
    async fn test_disabled_slashing_monitor_registers_no_task() {
        use tokio_util::sync::CancellationToken;

        let (exec, _rx) = TaskExecutor::for_test(CancellationToken::new());

        spawn(
            Arc::new(mock_failing()),
            Arc::new(ValidatorStore::new([0u8; 20], 100)),
            SlashedAction::None,
            &exec,
            12_000,
            &RvcMetrics::for_test(),
        );

        assert!(exec.registered_names().is_empty(), "SlashedAction::None must register no task");
    }

    /// Bound for a wait that ends at once when the runtime stays free.
    const HANG_GUARD: Duration = Duration::from_secs(2);

    /// Hold `save_lock` on a thread until the test releases it.
    fn hold_save_lock_on_thread(
        store: Arc<ValidatorStore>,
    ) -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>) {
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let _held = store.hold_save_lock();
            held_tx.send(()).expect("The test holds the receiver.");
            let _ = release_rx.recv_timeout(HANG_GUARD + Duration::from_secs(3));
        });
        held_rx.recv_timeout(HANG_GUARD).expect("The holder thread takes save_lock.");
        (release_tx, thread)
    }

    /// Wait on a thread of its own until `ready` is true, or until [`HANG_GUARD`].
    ///
    /// The wait does not use the async worker. A check that blocks that worker
    /// cannot hide a failed wait.
    fn wait_until_on_thread(ready: impl Fn() -> bool + Send + 'static) -> bool {
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + HANG_GUARD;
            while !ready() && std::time::Instant::now() < deadline {
                std::thread::yield_now();
            }
            ready()
        })
        .join()
        .expect("The observer thread must finish.")
    }

    /// Drive a current-thread runtime on its own thread until `stop` is notified.
    fn spawn_current_thread_runtime(
        stop: Arc<tokio::sync::Notify>,
        body: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("The test needs a runtime.");
            runtime.block_on(async move {
                tokio::spawn(body);
                stop.notified().await;
            });
        })
    }

    /// A held `save_lock` does not keep the slashing check on the async worker.
    /// The slashed key is already disabled in memory while that lock stays held.
    #[test]
    fn test_slashing_check_does_not_block_runtime_when_save_lock_is_held() {
        let pk = test_pubkey();
        let store = Arc::new(ValidatorStore::new([0u8; 20], 100));
        store.add_validator(validator_store::ValidatorConfig::new(pk)).unwrap();

        let (release, holder) = hold_save_lock_on_thread(Arc::clone(&store));
        let progressed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = Arc::new(tokio::sync::Notify::new());
        let runtime_store = Arc::clone(&store);
        let runtime_flag = Arc::clone(&progressed);
        let runtime = spawn_current_thread_runtime(Arc::clone(&stop), async move {
            let beacon = mock_with_validators(vec![make_validator_data(&pk, "active_slashed")]);
            let check_store = Arc::clone(&runtime_store);
            tokio::spawn(async move {
                check(&beacon, check_store, SlashedAction::DisableOnly).await;
            });
            tokio::spawn(async move {
                runtime_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            });
        });

        let store_for_wait = Arc::clone(&store);
        let flag_for_wait = Arc::clone(&progressed);
        let saw_progress = wait_until_on_thread(move || {
            flag_for_wait.load(std::sync::atomic::Ordering::SeqCst)
                && !store_for_wait.is_signing_enabled(&pk)
        });

        let _ = release.send(());
        holder.join().expect("The holder thread must finish.");
        stop.notify_one();
        runtime.join().expect("The runtime thread must finish.");

        assert!(
            saw_progress,
            "The slashing check holds the only async worker, or the key stays enabled, while save_lock is held."
        );
        assert!(
            !store.is_signing_enabled(&pk),
            "The slashed key stays enabled after the check ends."
        );
    }

    /// A disable listener that waits does not keep the slashing check on the
    /// async worker. The listener is the wait for the doppelganger `state_lock`.
    #[test]
    fn test_slashing_check_does_not_block_runtime_when_disable_listener_waits() {
        let pk = test_pubkey();
        let store = Arc::new(ValidatorStore::new([0u8; 20], 100));
        store.add_validator(validator_store::ValidatorConfig::new(pk)).unwrap();

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = std::sync::Mutex::new(release_rx);
        store.set_disable_listener(Arc::new(move |_| {
            entered_tx.send(()).expect("The test holds the receiver.");
            let _ = release_rx
                .lock()
                .expect("The listener lock is not poisoned.")
                .recv_timeout(HANG_GUARD + Duration::from_secs(3));
        }));

        let progressed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = Arc::new(tokio::sync::Notify::new());
        let runtime_store = Arc::clone(&store);
        let runtime_flag = Arc::clone(&progressed);
        let runtime = spawn_current_thread_runtime(Arc::clone(&stop), async move {
            let beacon = mock_with_validators(vec![make_validator_data(&pk, "active_slashed")]);
            let check_store = Arc::clone(&runtime_store);
            tokio::spawn(async move {
                check(&beacon, check_store, SlashedAction::DisableOnly).await;
            });
            tokio::spawn(async move {
                runtime_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            });
        });

        let listener_entered = entered_rx.recv_timeout(HANG_GUARD).is_ok();
        let flag_for_wait = Arc::clone(&progressed);
        let saw_progress =
            wait_until_on_thread(move || flag_for_wait.load(std::sync::atomic::Ordering::SeqCst));

        let _ = release_tx.send(());
        stop.notify_one();
        runtime.join().expect("The runtime thread must finish.");

        assert!(listener_entered, "The disable listener does not start.");
        assert!(
            saw_progress,
            "The slashing check holds the only async worker while the disable listener waits."
        );
        assert!(
            !store.is_signing_enabled(&pk),
            "The slashed key stays enabled while the disable listener waits."
        );
    }

    /// A full blocking pool does not delay the live disable of a slashed key.
    #[test]
    fn test_slashing_check_disables_in_memory_when_blocking_pool_is_full() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .expect("The test needs a runtime.");
        runtime.block_on(async {
            let pk = test_pubkey();
            let beacon = mock_with_validators(vec![make_validator_data(&pk, "active_slashed")]);
            let store = Arc::new(ValidatorStore::new([0u8; 20], 100));
            store.add_validator(validator_store::ValidatorConfig::new(pk)).unwrap();

            let listener_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let ran = Arc::clone(&listener_ran);
            store.set_disable_listener(Arc::new(move |_| {
                ran.store(true, std::sync::atomic::Ordering::SeqCst);
            }));

            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            tokio::task::spawn_blocking(move || {
                started_tx.send(()).expect("The test holds the receiver.");
                let _ = release_rx.recv_timeout(HANG_GUARD + Duration::from_secs(3));
            });
            started_rx.recv_timeout(HANG_GUARD).expect("The blocking pool thread starts.");

            let check_store = Arc::clone(&store);
            let check = tokio::spawn(async move {
                check(&beacon, check_store, SlashedAction::DisableOnly).await
            });

            let deadline = tokio::time::Instant::now() + HANG_GUARD;
            while store.is_signing_enabled(&pk) && tokio::time::Instant::now() < deadline {
                tokio::task::yield_now().await;
            }
            assert!(
                !store.is_signing_enabled(&pk),
                "The slashed key stays enabled while the blocking pool is full."
            );
            assert!(
                !listener_ran.load(std::sync::atomic::Ordering::SeqCst),
                "The disable listener runs while the blocking pool is still full."
            );

            let _ = release_tx.send(());
            let outcome = tokio::time::timeout(HANG_GUARD, check)
                .await
                .expect("The check must finish after the blocking pool is free.")
                .expect("The check task must not panic.");
            assert_eq!(outcome, SlashedOutcome::NoAction);
            assert!(
                listener_ran.load(std::sync::atomic::Ordering::SeqCst),
                "The disable listener does not run after the blocking pool is free."
            );
        });
    }

    /// Two slashed keys both stop signing while `save_lock` stays held.
    /// The first persist waits for that lock. The second key does not wait
    /// for the first persist.
    #[test]
    fn test_slashing_check_disables_every_slashed_key_while_save_lock_is_held() {
        let pk1 = test_pubkey();
        let pk2 = test_pubkey_b();
        let store = Arc::new(ValidatorStore::new([0u8; 20], 100));
        store.add_validator(validator_store::ValidatorConfig::new(pk1)).unwrap();
        store.add_validator(validator_store::ValidatorConfig::new(pk2)).unwrap();

        let (release, holder) = hold_save_lock_on_thread(Arc::clone(&store));
        let stop = Arc::new(tokio::sync::Notify::new());
        let runtime_store = Arc::clone(&store);
        let runtime = spawn_current_thread_runtime(Arc::clone(&stop), async move {
            let beacon = mock_with_validators(vec![
                make_validator_data(&pk1, "active_slashed"),
                make_validator_data(&pk2, "active_slashed"),
            ]);
            let check_store = Arc::clone(&runtime_store);
            tokio::spawn(async move {
                check(&beacon, check_store, SlashedAction::DisableOnly).await;
            });
        });

        let store_for_wait = Arc::clone(&store);
        let both_disabled = wait_until_on_thread(move || {
            !store_for_wait.is_signing_enabled(&pk1) && !store_for_wait.is_signing_enabled(&pk2)
        });

        let _ = release.send(());
        holder.join().expect("The holder thread must finish.");
        stop.notify_one();
        runtime.join().expect("The runtime thread must finish.");

        assert!(
            both_disabled,
            "A slashed key stays enabled while the persist of the other slashed key waits for save_lock."
        );
        assert!(
            !store.is_signing_enabled(&pk1) && !store.is_signing_enabled(&pk2),
            "A slashed key stays enabled after the check ends."
        );
    }

    /// ARCH-2g P1-9: enabled monitor is registered by name.
    #[tokio::test]
    async fn test_enabled_slashing_monitor_is_registered_by_name() {
        use tokio_util::sync::CancellationToken;

        let (exec, _rx) = TaskExecutor::for_test(CancellationToken::new());
        spawn_with_interval(
            Arc::new(mock_failing()),
            Arc::new(ValidatorStore::new([0u8; 20], 100)),
            SlashedAction::DisableOnly,
            &exec,
            Duration::from_secs(3600),
            &RvcMetrics::for_test(),
        );
        assert_eq!(exec.registered_names(), vec!["slashing_monitor"]);
        let _ = exec.shutdown(crate::bootstrap::executor::TierBudget::default()).await;
    }
}
