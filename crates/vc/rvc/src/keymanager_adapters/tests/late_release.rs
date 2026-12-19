//! #1824: an import hold that ends long after the forward window of the key
//! starts a new window, through the real enable task, store and machine.

use super::*;

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use doppelganger::{
    ClockReading, EpochLiveness, ForwardWindowStatus, ValidatorLivenessData, CLOSED_EPOCH_SLOT,
    MAX_HOLD_RELEASE_DELAY,
};
use keymanager_api::DoppelgangerLifecycle;

/// The production [`ValidatorManagerAdapter`] with a wall clock that can be
/// behind the hold. It also reads the signing gate just after the store
/// published the key.
struct ObservedManager {
    inner: ValidatorManagerAdapter,
    machine: Arc<ForwardWindowMachine>,
    key: crypto::PublicKey,
    wall_clock_behind: AtomicBool,
    refused_releases: AtomicU64,
    signing_open_at_publish: parking_lot::Mutex<Option<bool>>,
}

impl ValidatorManager for ObservedManager {
    fn add_validator(&self, pubkey: Pubkey, enabled: bool) -> Result<(), String> {
        self.inner.add_validator(pubkey, enabled)
    }

    fn remove_validator(&self, pubkey: &Pubkey) -> Result<bool, String> {
        self.inner.remove_validator(pubkey)
    }

    fn set_validator_enabled(&self, pubkey: &Pubkey, enabled: bool) -> Result<(), String> {
        self.inner.set_validator_enabled(pubkey, enabled)
    }

    fn begin_doppelganger_hold(&self, pubkey: Pubkey, until_unix: u64) -> Result<bool, String> {
        self.inner.begin_doppelganger_hold(pubkey, until_unix)
    }

    fn armed_hold_unix(&self, pubkey: &Pubkey) -> Option<u64> {
        self.inner.armed_hold_unix(pubkey)
    }

    fn is_doppelganger_hold(&self, pubkey: &Pubkey) -> bool {
        self.inner.is_doppelganger_hold(pubkey)
    }

    fn release_doppelganger_hold(&self, pubkey: &Pubkey) -> Result<bool, String> {
        // The store refuses a release before its wall-clock deadline like this.
        let released = if self.wall_clock_behind.load(Ordering::SeqCst) {
            Ok(false)
        } else {
            self.inner.release_doppelganger_hold(pubkey)
        };
        if released == Ok(true) {
            *self.signing_open_at_publish.lock() = Some(self.machine.is_signing_enabled(&self.key));
        } else {
            self.refused_releases.fetch_add(1, Ordering::SeqCst);
        }
        released
    }
}

struct Rig {
    key: crypto::PublicKey,
    machine: Arc<ForwardWindowMachine>,
    clock: Arc<parking_lot::Mutex<ClockReading>>,
    epoch: Arc<AtomicU64>,
    store: Arc<ValidatorStore>,
    manager: Arc<ObservedManager>,
    lifecycle: Arc<DoppelgangerLifecycle>,
    validators_dir: PathBuf,
    root: TempDir,
}

impl Rig {
    /// A key with an import hold whose deadline is past. No enable task runs.
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let validators_dir = root.path().join("validators");
        std::fs::create_dir(&validators_dir).unwrap();
        let validators = validators_dir.join("validators.toml");
        std::fs::write(
            &validators,
            "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n",
        )
        .unwrap();
        let store = Arc::new(ValidatorStore::load_from_config(&validators).expect("validators"));
        let key = SecretKey::generate().public_key();
        assert!(store.begin_doppelganger_hold(&key.to_bytes(), 1).expect("hold"));

        let clock = Arc::new(parking_lot::Mutex::new(ClockReading {
            monotonic: Duration::from_secs(1_000_000),
            wall: Duration::from_secs(1_800_000_000),
        }));
        let read = Arc::clone(&clock);
        let reader: Arc<dyn slashing::SlashingDbReader> =
            Arc::new(SlashingDb::open_in_memory().expect("slashing db"));
        let machine = Arc::new(
            ForwardWindowMachine::new(reader, 1, [0x11; 32])
                .with_window_clock(Arc::new(move || Some(*read.lock()))),
        );
        let epoch = Arc::new(AtomicU64::new(10));
        let provided = Arc::clone(&epoch);
        let monitor = Arc::new(ForwardWindowMonitor::new(
            Arc::clone(&machine),
            Arc::new(move || provided.load(Ordering::SeqCst)),
        ));
        let manager = Arc::new(ObservedManager {
            inner: ValidatorManagerAdapter::new(Arc::clone(&store)),
            machine: Arc::clone(&machine),
            key: key.clone(),
            wall_clock_behind: AtomicBool::new(false),
            refused_releases: AtomicU64::new(0),
            signing_open_at_publish: parking_lot::Mutex::new(None),
        });
        let lifecycle = Arc::new(DoppelgangerLifecycle::new(
            Duration::from_secs(768),
            monitor,
            Arc::clone(&manager) as Arc<dyn ValidatorManager>,
        ));
        Self { key, machine, clock, epoch, store, manager, lifecycle, validators_dir, root }
    }

    /// Move both clocks of the machine.
    fn pass(&self, time: Duration) {
        let mut clock = self.clock.lock();
        clock.monotonic += time;
        clock.wall += time;
    }

    /// Register the key and start the enable task of its hold.
    fn arm(&self) {
        self.lifecycle.rearm_persisted_hold(self.key.to_bytes(), Duration::ZERO);
    }

    /// Two closed not-live epochs complete the window of this machine.
    fn complete_window(&self) {
        let start = self.epoch.load(Ordering::SeqCst);
        for current in [start + 2, start + 3] {
            let answers = [current - 1, current].map(|epoch| EpochLiveness {
                epoch,
                samples: Some(vec![ValidatorLivenessData {
                    index: hex::encode(self.key.to_bytes()),
                    is_live: false,
                }]),
            });
            let _ = self.machine.apply_liveness_tick(&answers, current, CLOSED_EPOCH_SLOT);
        }
        self.epoch.store(start + 3, Ordering::SeqCst);
        assert_eq!(self.machine.status(&self.key), ForwardWindowStatus::Safe, "fixture");
    }

    fn enabled_in_store(&self) -> bool {
        self.store.is_signing_enabled(&self.key.to_bytes())
    }

    /// Both gates that a duty needs.
    fn can_sign(&self) -> bool {
        self.enabled_in_store() && self.machine.is_signing_enabled(&self.key)
    }

    /// The hold ended too late: the key is enabled, and it signs only after a
    /// new window.
    fn assert_new_window(&self) {
        assert!(self.enabled_in_store(), "the hold must end");
        assert_eq!(
            *self.manager.signing_open_at_publish.lock(),
            Some(false),
            "the key must not sign between the end of the hold and the new window"
        );
        assert_eq!(self.machine.status(&self.key), ForwardWindowStatus::Pending);
        assert!(!self.can_sign());
        self.complete_window();
        assert!(self.can_sign(), "the new window must open the gate");
    }
}

/// Run the enable task. Tokio time is paused, so this takes no real time.
async fn run_enable_task() {
    tokio::time::sleep(Duration::from_secs(5)).await;
}

#[tokio::test(start_paused = true)]
async fn a_validators_file_that_stays_unwritable_past_the_window_starts_a_new_window() {
    let rig = Rig::new();
    // A missing directory fails each write, also for root.
    let away = rig.root.path().join("away");
    std::fs::rename(&rig.validators_dir, &away).unwrap();
    rig.arm();
    run_enable_task().await;
    rig.complete_window();
    rig.pass(MAX_HOLD_RELEASE_DELAY + Duration::from_secs(1));
    run_enable_task().await;
    assert!(rig.manager.refused_releases.load(Ordering::SeqCst) > 1, "the task must retry");
    assert!(!rig.enabled_in_store(), "a failed write must keep the hold");

    std::fs::rename(&away, &rig.validators_dir).unwrap();
    run_enable_task().await;
    rig.assert_new_window();
}

/// The wall clock goes back by one hour after the window, so the store refuses
/// the release. At the release, the wall clock is still before the end of the
/// window, and only a short time passed.
#[tokio::test(start_paused = true)]
async fn a_wall_clock_that_steps_back_past_the_window_starts_a_new_window() {
    let rig = Rig::new();
    rig.manager.wall_clock_behind.store(true, Ordering::SeqCst);
    rig.arm();
    run_enable_task().await;
    rig.complete_window();
    rig.pass(Duration::from_secs(10));
    rig.clock.lock().wall -= Duration::from_secs(3_600);
    run_enable_task().await;
    assert!(rig.manager.refused_releases.load(Ordering::SeqCst) > 1, "the task must re-arm");
    assert!(!rig.enabled_in_store(), "an early release must keep the hold");
    assert_eq!(
        rig.machine.status(&rig.key),
        ForwardWindowStatus::Safe,
        "a refused release must not start a window"
    );

    rig.manager.wall_clock_behind.store(false, Ordering::SeqCst);
    run_enable_task().await;
    rig.assert_new_window();
}

#[tokio::test(start_paused = true)]
async fn a_hold_that_ends_before_the_window_starts_no_second_window() {
    let rig = Rig::new();
    rig.arm();
    run_enable_task().await;
    assert!(rig.enabled_in_store(), "the hold must end");
    assert!(!rig.can_sign(), "the first window still runs");
    rig.complete_window();
    rig.pass(MAX_HOLD_RELEASE_DELAY * 2);
    run_enable_task().await;
    assert!(rig.can_sign(), "the hold ended on time, so one window is sufficient");
}
