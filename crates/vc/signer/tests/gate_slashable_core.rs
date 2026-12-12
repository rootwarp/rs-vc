//! RF4-05: SigningGate delegates to `sign_slashable` — metrics + enablement recheck.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crypto::{KeyManager, LocalSigner, PublicKey, SecretKey};
use doppelganger::SigningEnablement;
use eth_types::Root;
use rvc_signer::metrics::{slashing_result, tx_hold_kind};
use rvc_signer::{SignerMetrics, SigningGate, SigningGateError, ValidatorLockMap};

const GVR: Root = [0xa5; 32];

struct FlipEnablement {
    enabled: AtomicBool,
}
impl SigningEnablement for FlipEnablement {
    fn is_signing_enabled(&self, _pubkey: &PublicKey) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    fn voluntary_exit_only(&self) -> bool {
        false
    }

    fn blocked_by_doppelganger(&self, _pubkey: &PublicKey) -> bool {
        false
    }
}

/// Gate records the same metric families as SignerService on success and on block.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_gate_metrics_recorded_on_success_and_on_block() {
    let db = common::open_db();
    let (pubkey, gate) = common::gate_allowed(SecretKey::generate(), Arc::clone(&db));

    let metrics = gate.metrics();
    let checks = |result| metrics.slashing_protection_checks.with_label_values(&[result]).get();
    let holds = || {
        let kind = [tx_hold_kind::BLOCK];
        metrics.slashing_tx_hold_duration_ms.with_label_values(&kind).get_sample_count()
    };
    let durations = || {
        let histogram = metrics.signing_duration_seconds.with_label_values(&[] as &[&str]);
        histogram.get_sample_count()
    };

    // Success path.
    let ok = gate.sign_block(&pubkey, 100, [0x01; 32], GVR, "test").await;
    assert!(ok.is_ok(), "first sign_block must succeed: {ok:?}");

    assert_eq!(checks(slashing_result::SAFE), 1, "one safe check on success");
    assert_eq!(checks(slashing_result::BLOCKED), 0);
    assert_eq!((holds(), durations()), (1, 1), "one tx hold and one duration on success");

    // Blocked path (double proposal, different root).
    let blocked = gate.sign_block(&pubkey, 100, [0x02; 32], GVR, "test").await;
    assert!(
        matches!(blocked, Err(SigningGateError::SlashingBlocked(_))),
        "conflicting block must be SlashingBlocked: {blocked:?}"
    );

    assert_eq!(checks(slashing_result::SAFE), 1);
    assert_eq!(checks(slashing_result::BLOCKED), 1, "one blocked check on slashing rejection");
    assert_eq!((holds(), durations()), (2, 1), "a blocked sign has a tx hold and no duration");
}

/// Gate re-checks enablement under the per-validator lock (Safe→Detected TOCTOU).
///
/// Current-thread runtime: the spawned sign fires `started`, then runs without
/// yielding until the held lock parks it, so the flip comes after the outer
/// check. The lock-handle count shows the park.
#[tokio::test(flavor = "current_thread")]
async fn test_gate_reenables_check_under_lock() {
    let sk = SecretKey::generate();
    let pubkey = sk.public_key();
    let pubkey_bytes = pubkey.to_bytes();
    let mut km = KeyManager::new();
    km.insert(sk);
    let signer = Arc::new(crypto::CompositeSigner::new(LocalSigner::new(km)));
    let db = common::open_db();
    let locks = Arc::new(ValidatorLockMap::new());
    let enablement = Arc::new(FlipEnablement { enabled: AtomicBool::new(true) });
    let gate = SigningGate::new(
        Arc::clone(&db),
        Arc::clone(&enablement) as Arc<dyn SigningEnablement>,
        signer,
        Arc::clone(&locks),
        SignerMetrics::for_test(),
    );

    // Hold the lock so sign_block waits after its outer enablement check.
    let held = locks.lock(&pubkey_bytes).await;

    let lock_handles = || Arc::strong_count(&locks.get(&pubkey_bytes));
    let before = lock_handles();
    let started = Arc::new(tokio::sync::Notify::new());
    let fired = Arc::clone(&started);
    let pk = pubkey.clone();
    let join = tokio::spawn(async move {
        fired.notify_one();
        gate.sign_block(&pk, 55, [0xab; 32], GVR, "test").await
    });
    started.notified().await;
    assert_eq!(lock_handles(), before + 1, "sign_block must be parked on the held lock");

    enablement.enabled.store(false, Ordering::SeqCst);
    drop(held);

    let result = tokio::time::timeout(Duration::from_secs(30), join)
        .await
        .expect("hang guard")
        .expect("join");
    assert!(
        matches!(result, Err(SigningGateError::BlockedByDoppelganger)),
        "under-lock recheck must refuse after flip; got {result:?}"
    );

    // No phantom row.
    let pubkey_hex = hex::encode(pubkey_bytes);
    let blocks = db.get_blocks(&pubkey_hex).expect("get_blocks");
    assert!(blocks.is_empty(), "blocked recheck must not write a row: {blocks:?}");
}
