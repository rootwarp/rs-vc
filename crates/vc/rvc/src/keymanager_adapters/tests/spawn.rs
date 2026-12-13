use super::*;

// ── RF5-08: spawn_keymanager_api / build_keymanager_api ─────────────────

use crate::config::Config;
use crate::deletion_denylist::DeletionDenylist;

fn test_fork_schedule() -> Arc<ForkSchedule> {
    Arc::new(ForkSchedule {
        genesis_fork_version: [0, 0, 0, 0],
        altair_fork_epoch: 10,
        altair_fork_version: [1, 0, 0, 0],
        bellatrix_fork_epoch: 20,
        bellatrix_fork_version: [2, 0, 0, 0],
        capella_fork_epoch: 30,
        capella_fork_version: [3, 0, 0, 0],
        deneb_fork_epoch: 40,
        deneb_fork_version: [4, 0, 0, 0],
        electra_fork_epoch: 50,
        electra_fork_version: [5, 0, 0, 0],
        fulu_fork_epoch: 60,
        fulu_fork_version: [6, 0, 0, 0],
        gloas_fork_epoch: u64::MAX,
        gloas_fork_version: [7, 0, 0, 0],
    })
}

fn spawn_test_deps(
    keystore_dir: &Path,
    forward_window_machine: Option<Arc<ForwardWindowMachine>>,
) -> KeymanagerApiDeps {
    use crate::key_admission::KeyAdmissionService;

    let composite = create_empty_composite_signer();
    let slashing_db = Arc::new(SlashingDb::open_in_memory().unwrap());
    let signer = Arc::new(
        SignerService::for_test(composite.clone(), Arc::clone(&slashing_db))
            .with_enablement(always_enabled()),
    );
    let beacon_config = beacon::BeaconClientConfig::new("http://127.0.0.1:9");
    let beacon_client: Arc<dyn bn_manager::BeaconNodeClient> =
        Arc::new(BeaconClient::for_test(beacon_config).expect("test beacon client"));
    let (key_gen_tx, _rx) = watch::channel(0u64);
    let pubkey_map = create_pubkey_map();
    let validator_store = Arc::new(ValidatorStore::new([0u8; 20], 100));
    let deletion_denylist =
        Arc::new(DeletionDenylist::empty_at(keystore_dir.join(".rvc.deleted_keys")));
    let epoch_clock = Arc::new(MonotonicEpochClock::new(0, 12_000));
    let admissions = Arc::new(KeyAdmissionService::new(
        Arc::clone(&pubkey_map),
        key_gen_tx.clone(),
        Arc::clone(&composite),
        Arc::clone(&validator_store),
        Arc::clone(&deletion_denylist),
        forward_window_machine.clone(),
        Arc::clone(&epoch_clock),
    ));
    KeymanagerApiDeps {
        composite_signer: composite,
        slashing_db,
        genesis_validators_root: [0x11u8; 32],
        validator_store,
        beacon_client,
        signer,
        fork_schedule: test_fork_schedule(),
        deletion_denylist,
        attesting_enabled: Arc::new(AtomicBool::new(true)),
        forward_window_machine,
        epoch_clock,
        pubkey_map,
        key_gen_tx,
        admissions,
        quiesce_registry: Arc::new(crate::quiesce::QuiesceRegistry::new()),
        slot_clock: {
            let clock = Arc::new(timing::MockSlotClock::new(
                1_606_824_023,
                std::time::Duration::from_secs(12),
                32,
            ));
            clock.set_slot_with_offset_ms(0, 8_000);
            clock
        },
        tracked_keys: Arc::new(crate::quiesce::TrackedKeys::new()),
        web3signer_keys: Default::default(),
        metrics: crate::metrics::RvcMetrics::for_test(),
    }
}

fn spawn_test_config(dir: &TempDir, enabled: bool, address: &str) -> Config {
    Config {
        keymanager: crate::config::KeymanagerConfig {
            enabled,
            address: Some(address.to_string()),
            token_file: Some(dir.path().join("km-token.txt")),
            ..Default::default()
        },
        keystore_path: dir.path().to_path_buf(),
        doppelganger_detection: true,
        disable_keystore_locking: true,
        allow_fresh_db: true,
        ..Default::default()
    }
}

/// Disabled config must not construct adapters, token file, or re-arm.
#[test]
fn test_spawn_keymanager_api_disabled_constructs_nothing() {
    let dir = TempDir::new().unwrap();
    let config = spawn_test_config(&dir, false, "127.0.0.1:0");
    let deps = spawn_test_deps(dir.path(), None);

    let built = build_keymanager_api(&config, deps).expect("disabled must succeed");
    assert!(built.is_none(), "disabled keymanager must construct nothing");
    assert!(
        !config.keymanager.token_file.as_ref().unwrap().exists(),
        "token file must not be created when disabled"
    );

    // spawn path is also a no-op
    let deps = spawn_test_deps(dir.path(), None);
    let (exec, _rx) = TaskExecutor::for_test(CancellationToken::new());
    let started = spawn_keymanager_api(&config, deps, None, &exec).expect("disabled spawn is Ok");
    assert!(!started, "disabled spawn must not start a task");
    assert!(exec.registered_names().is_empty());
}

/// Both monitor variants re-arm exactly once (single call site after branch).
#[test]
fn test_spawn_keymanager_api_rearms_gate_exactly_once_for_both_monitors() {
    let dir = TempDir::new().unwrap();
    // Real BLS key: ForwardWindowMonitor validates encoding; the time-based
    // gate accepts any 48-byte array.
    let crypto_pk = SecretKey::generate().public_key();
    let pk: Pubkey = crypto_pk.to_bytes();
    let now_unix =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    std::fs::write(
        import_meta_path(dir.path(), &pk),
        format!("{{\"imported_unix_seconds\":{now_unix}}}"),
    )
    .unwrap();

    // 1) Disabled / no-machine path (window non-zero so re-arm still runs)
    {
        let config = spawn_test_config(&dir, true, "127.0.0.1:0");
        let deps = spawn_test_deps(dir.path(), None);
        let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
        assert_eq!(built.monitor_kind, DoppelgangerMonitorKind::Disabled);
        assert!(!built.doppelganger_window.is_zero());
        assert!(
            built.doppelganger_monitor.is_doppelganger_safe(&pk),
            "always-safe Disabled monitor stays safe after re-arm"
        );
    }

    // 2) Forward-window path — same sidecar, fresh machine
    {
        struct NoPrior;
        impl slashing::SlashingDbReader for NoPrior {
            fn last_signed_attestation(
                &self,
                _pubkey: &str,
                _gvr: &Root,
            ) -> Option<slashing::TargetEpoch> {
                None
            }
        }
        let reader: Arc<dyn slashing::SlashingDbReader> = Arc::new(NoPrior);
        let machine = Arc::new(ForwardWindowMachine::new(reader, 2, [0xefu8; 32]));
        let config = spawn_test_config(&dir, true, "127.0.0.1:0");
        let deps = spawn_test_deps(dir.path(), Some(Arc::clone(&machine)));
        let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
        assert_eq!(built.monitor_kind, DoppelgangerMonitorKind::ForwardWindow);
        assert!(
            !built.doppelganger_monitor.is_doppelganger_safe(&pk),
            "forward-window monitor must re-arm recent import exactly once"
        );
        // Machine registered the key as Pending (import-strict)
        assert_eq!(machine.status(&crypto_pk), doppelganger::ForwardWindowStatus::Pending);
    }
}

/// Two epochs at a 6 s slot is 384 s. A 12 s clock would hold for 768 s.
#[test]
fn test_spawn_keymanager_api_six_second_slots_hold_for_two_epochs() {
    let dir = TempDir::new().unwrap();
    let config = spawn_test_config(&dir, true, "127.0.0.1:0");
    let mut deps = spawn_test_deps(dir.path(), None);
    deps.slot_clock =
        Arc::new(timing::MockSlotClock::new(1_606_824_023, std::time::Duration::from_secs(6), 32));
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
    assert_eq!(built.doppelganger_window, std::time::Duration::from_secs(384));
}

/// Opt-out (`forward_window_machine: None`) selects the always-safe monitor.
///
/// Written against `DoppelgangerMonitorKind::Disabled` so this is RED until
/// the TimeBasedGate rename lands (ARCH-7c).
#[test]
fn test_doppelganger_optout_monitor_reports_every_key_safe() {
    let dir = TempDir::new().unwrap();
    let mut config = spawn_test_config(&dir, true, "127.0.0.1:0");
    config.doppelganger_detection = false;
    let deps = spawn_test_deps(dir.path(), None);
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");

    assert_eq!(
        built.monitor_kind,
        DoppelgangerMonitorKind::Disabled,
        "opt-out must select the always-safe Disabled monitor"
    );
    assert!(
        built.doppelganger_window.is_zero(),
        "opt-out window is Duration::ZERO (keys enable immediately)"
    );

    let unknown = test_pubkey(0x11);
    assert!(
        built.doppelganger_monitor.is_doppelganger_safe(&unknown),
        "unknown key is immediately safe on the opt-out path"
    );

    let monitored = test_pubkey(0x22);
    built.doppelganger_monitor.start_monitoring(monitored);
    assert!(
        built.doppelganger_monitor.is_doppelganger_safe(&monitored),
        "freshly start_monitoring-ed key is immediately safe on the opt-out path"
    );
}

/// Zero window must skip `scan_and_rearm_gate` (spawn.rs re-arm guard).
#[test]
#[tracing_test::traced_test]
fn test_doppelganger_optout_rearm_is_not_invoked_on_zero_window() {
    let dir = TempDir::new().unwrap();
    let pk = test_pubkey(0x33);
    let now_unix =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    std::fs::write(
        import_meta_path(dir.path(), &pk),
        format!("{{\"imported_unix_seconds\":{now_unix}}}"),
    )
    .unwrap();

    let mut config = spawn_test_config(&dir, true, "127.0.0.1:0");
    config.doppelganger_detection = false;
    let deps = spawn_test_deps(dir.path(), None);
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");

    assert!(built.doppelganger_window.is_zero());
    assert_eq!(built.monitor_kind, DoppelgangerMonitorKind::Disabled);
    assert!(!logs_contain("re-arming"), "zero window must not invoke scan_and_rearm_gate");
}

/// Machine present → ForwardWindow monitor is selected.
#[test]
fn test_spawn_keymanager_api_uses_forward_window_monitor_when_machine_present() {
    let dir = TempDir::new().unwrap();
    struct NoPrior;
    impl slashing::SlashingDbReader for NoPrior {
        fn last_signed_attestation(
            &self,
            _pubkey: &str,
            _gvr: &Root,
        ) -> Option<slashing::TargetEpoch> {
            None
        }
    }
    let reader: Arc<dyn slashing::SlashingDbReader> = Arc::new(NoPrior);
    let machine = Arc::new(ForwardWindowMachine::new(reader, 2, [0xabu8; 32]));
    let config = spawn_test_config(&dir, true, "127.0.0.1:0");
    let deps = spawn_test_deps(dir.path(), Some(machine));
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
    assert_eq!(
        built.monitor_kind,
        DoppelgangerMonitorKind::ForwardWindow,
        "forward_window_machine must select ForwardWindow monitor"
    );
}

/// Non-loopback bind emits the security warning (behavior preserved).
#[test]
#[tracing_test::traced_test]
fn test_spawn_keymanager_api_warns_on_non_loopback_bind() {
    let dir = TempDir::new().unwrap();
    // 0.0.0.0:0 is non-loopback; bind is not attempted by build_keymanager_api.
    let config = spawn_test_config(&dir, true, "0.0.0.0:0");
    let deps = spawn_test_deps(dir.path(), None);
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
    assert!(!built.addr.ip().is_loopback());
    assert!(logs_contain("non-loopback address"), "must warn when Keymanager binds non-loopback");
}

/// Loopback remains the default when the keymanager address is unset.
#[test]
fn keymanager_bind_addr_defaults_to_loopback() {
    let dir = TempDir::new().unwrap();
    let mut config = spawn_test_config(&dir, true, "0.0.0.0:1");
    config.keymanager.address = None;
    let addr = keymanager_bind_addr(&config).expect("default addr");
    assert_eq!(addr, "127.0.0.1:5062".parse().unwrap());
    assert!(addr.ip().is_loopback(), "unset keymanager address must stay on loopback");
}

/// `build_keymanager_api` must forward the DB's `GroupCommitConfig` into the
/// import gate. Reverting `spawn.rs` to `ImportWindowGate::new(clock)` (default
/// knobs) fails both independent variations below.
#[test]
fn build_keymanager_api_wires_group_commit_config_into_import_gate() {
    use crate::keymanager_adapters::import_window::ImportWindowGate;
    use slashing::GroupCommitConfig;
    use std::time::Duration;
    use timing::{MockSlotClock, SlotClock};

    let default_post = ImportWindowGate::new(Arc::new(MockSlotClock::new(
        1_606_824_023,
        Duration::from_secs(12),
        32,
    )) as Arc<dyn SlotClock>)
    .post_admit();

    // Vary batch_size with the default wait-to-fill.
    {
        let dir = TempDir::new().unwrap();
        let config = spawn_test_config(&dir, true, "127.0.0.1:0");
        let deps = spawn_test_deps(dir.path(), None);
        let cfg = GroupCommitConfig {
            batch_size: GroupCommitConfig::DEFAULT_BATCH_SIZE * 2,
            wait_to_fill: GroupCommitConfig::DEFAULT_WAIT_TO_FILL,
        };
        deps.slashing_db.set_group_commit(cfg);
        let expected = ImportWindowGate::new(Arc::clone(&deps.slot_clock)).with_group_commit(cfg);
        let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
        assert_ne!(
            expected.post_admit(),
            default_post,
            "fixture batch_size must change post_admit vs default"
        );
        assert_eq!(
            built.import_window_gate.post_admit(),
            expected.post_admit(),
            "spawn must wire batch_size from the DB into the gate"
        );
    }

    // Vary wait_to_fill_ms with the default batch_size.
    {
        let dir = TempDir::new().unwrap();
        let config = spawn_test_config(&dir, true, "127.0.0.1:0");
        let deps = spawn_test_deps(dir.path(), None);
        let cfg = GroupCommitConfig {
            batch_size: GroupCommitConfig::DEFAULT_BATCH_SIZE,
            wait_to_fill: Duration::from_millis(50),
        };
        deps.slashing_db.set_group_commit(cfg);
        let expected = ImportWindowGate::new(Arc::clone(&deps.slot_clock)).with_group_commit(cfg);
        let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
        assert_ne!(
            expected.post_admit(),
            default_post,
            "fixture wait_to_fill must change post_admit vs default"
        );
        assert_eq!(
            built.import_window_gate.post_admit(),
            expected.post_admit(),
            "spawn must wire wait_to_fill from the DB into the gate"
        );
    }
}

/// Enabled spawn registers on the executor and drains after token cancel.
#[tokio::test]
async fn test_spawn_keymanager_api_returns_a_joinable_handle() {
    use std::time::Duration;

    use crate::bootstrap::executor::{TaskExecutor, TierBudget};

    let dir = TempDir::new().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = spawn_test_config(&dir, true, &addr.to_string());
    let deps = spawn_test_deps(dir.path(), None);
    let token = CancellationToken::new();
    let (exec, _rx) = TaskExecutor::for_test(token.clone());
    let started = spawn_keymanager_api(&config, deps, Some(listener), &exec).expect("spawn");
    assert!(started, "enabled must start keymanager_api");
    assert_eq!(exec.registered_names(), vec!["keymanager_api"]);

    // Wait until the listener accepts.
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    token.cancel();
    let outcome =
        tokio::time::timeout(Duration::from_secs(2), exec.shutdown(TierBudget::default()))
            .await
            .expect("keymanager must complete within 2s after cancel");
    assert!(
        outcome.joined.contains(&"keymanager_api") || outcome.aborted.contains(&"keymanager_api"),
        "keymanager_api must be drained"
    );
}

/// The monitor `build_keymanager_api` returns skips a DELETE cancel while a key
/// backend holds the key, and cancels once none does.
#[test]
fn built_monitor_skips_cancel_while_a_backend_holds_the_key() {
    use doppelganger::ForwardWindowStatus;

    let dir = TempDir::new().unwrap();
    let reader: Arc<dyn slashing::SlashingDbReader> =
        Arc::new(SlashingDb::open_in_memory().expect("slashing db"));
    let machine = Arc::new(ForwardWindowMachine::new(reader, 2, [0xab; 32]));
    let config = spawn_test_config(&dir, true, "127.0.0.1:0");
    let deps = spawn_test_deps(dir.path(), Some(Arc::clone(&machine)));
    let composite = Arc::clone(&deps.composite_signer);
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
    let monitor = &built.doppelganger_monitor;
    let secret = SecretKey::generate();
    let public = secret.public_key();
    let pk = public.to_bytes();
    machine.register_for_import(&public, 5);
    let mut seen = Vec::new();

    composite.add_local_key(secret);
    monitor.cancel_monitoring(&pk);
    seen.push(machine.status(&public));
    assert!(composite.remove_local_key(&pk));
    composite.add_remote_key(pk, Arc::new(LocalSigner::new(KeyManager::new())));
    monitor.cancel_monitoring(&pk);
    seen.push(machine.status(&public));
    assert!(composite.remove_remote_key(&pk));
    monitor.cancel_monitoring(&pk);
    seen.push(machine.status(&public));
    let grpc = add_grpc_remote_key(&composite).public_key();
    machine.register_for_import(&grpc, 5);
    monitor.cancel_monitoring(&grpc.to_bytes());
    seen.push(machine.status(&grpc));

    assert_eq!(
        seen,
        [
            ForwardWindowStatus::Pending,
            ForwardWindowStatus::Pending,
            ForwardWindowStatus::Unmonitored,
            ForwardWindowStatus::Pending,
        ],
        "[K local, K remote, K in no backend, gRPC key]"
    );
}

/// #1187: the built monitor's cancel does not take `deps.tracked_keys`. It
/// runs under `state_lock` in a DELETE teardown that already holds that lock,
/// and no `state_lock` holder may wait for `TrackedKeys`.
#[test]
fn built_monitor_cancel_does_not_wait_for_deps_tracked_keys() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = TempDir::new().unwrap();
    let reader: Arc<dyn slashing::SlashingDbReader> =
        Arc::new(SlashingDb::open_in_memory().expect("slashing db"));
    let machine = Arc::new(ForwardWindowMachine::new(reader, 2, [0xab; 32]));
    let config = spawn_test_config(&dir, true, "127.0.0.1:0");
    let deps = spawn_test_deps(dir.path(), Some(Arc::clone(&machine)));
    let tracked_keys = Arc::clone(&deps.tracked_keys);
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
    let public = SecretKey::generate().public_key();
    machine.register_for_import(&public, 5);

    let key_set = tracked_keys.lock();
    let before = tracked_keys.contended();
    let returned = Arc::new(AtomicBool::new(false));
    let cancel = std::thread::spawn({
        let monitor = Arc::clone(&built.doppelganger_monitor);
        let returned = Arc::clone(&returned);
        let pk = public.to_bytes();
        move || {
            monitor.cancel_monitoring(&pk);
            returned.store(true, Ordering::SeqCst);
        }
    });
    wait_until_blocked_or_returned(&tracked_keys, before, &returned);
    let returned_under_lock = returned.load(Ordering::SeqCst);
    drop(key_set);
    cancel.join().expect("cancel thread");

    assert!(returned_under_lock, "the cancel waited for deps.tracked_keys");
    assert_eq!(machine.status(&public), doppelganger::ForwardWindowStatus::Unmonitored);
}

/// 628-4: the keystore, remote and signing-quiesce adapters hold the one
/// `TrackedKeys` the caller passes in, so every keymanager key-set writer
/// serialises on it.
#[test]
fn adapters_share_one_tracked_keys() {
    let dir = TempDir::new().unwrap();
    let config = spawn_test_config(&dir, true, "127.0.0.1:0");
    let deps = spawn_test_deps(dir.path(), None);
    let shared = Arc::clone(&deps.tracked_keys);
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
    let held = &built.adapter_tracked_keys;

    assert_eq!(
        [
            Arc::ptr_eq(&shared, &held.keystore),
            Arc::ptr_eq(&shared, &held.remote),
            Arc::ptr_eq(&shared, &held.signing_quiesce),
        ],
        [true; 3],
        "[keystore, remote, signing quiesce] adapter on deps.tracked_keys"
    );
}

/// The keystore adapter admits, and the remote DELETE cancels windows,
/// through the one `deps.admissions` the secret-provider refresh also uses.
#[test]
fn adapters_admit_and_cancel_through_deps_admissions() {
    let dir = TempDir::new().unwrap();
    let config = spawn_test_config(&dir, true, "127.0.0.1:0");
    let deps = spawn_test_deps(dir.path(), None);
    let admissions = Arc::clone(&deps.admissions);
    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");

    assert_eq!(
        [
            Arc::ptr_eq(&built.keystore_admissions, &admissions),
            built.remote_window_cancel.as_ref().is_some_and(|held| Arc::ptr_eq(held, &admissions)),
        ],
        [true; 2],
        "[keystore admits, remote cancels] through deps.admissions"
    );
}

/// `build_keymanager_api` lists the boot Web3Signer keys of the deps as
/// read-only, under the configured URL without its credentials.
#[tokio::test]
async fn build_keymanager_api_lists_startup_web3signer_keys_read_only() {
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let dir = TempDir::new().unwrap();
    let mut config = spawn_test_config(&dir, true, "127.0.0.1:0");
    config.keymanager.remote_signer_url = Some("https://operator:hunter2@signer:9000".into());
    let mut deps = spawn_test_deps(dir.path(), None);
    let pk = SecretKey::generate().public_key().to_bytes();
    deps.web3signer_keys = Arc::new(crate::web3signer_keys::Web3SignerKeys::new([pk]));

    let built = build_keymanager_api(&config, deps).expect("build").expect("enabled");
    let token = std::fs::read_to_string(&built.token_path).expect("token file");
    let request = axum::http::Request::builder()
        .uri("/eth/v1/remotekeys")
        .header("Authorization", format!("Bearer {}", token.trim()))
        .body(axum::body::Body::empty())
        .unwrap();
    let response = built.server.router().oneshot(request).await.unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let listed: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(listed["data"][0]["pubkey"], pubkey_hex(pk), "{listed}");
    assert_eq!(listed["data"][0]["readonly"], true, "{listed}");
    let url = listed["data"][0]["url"].as_str().expect("url");
    assert_eq!(url, crate::config::redact_url("https://operator:hunter2@signer:9000"));
    assert!(!url.contains("hunter2"), "{url}");
}
