//! `DELETE /eth/v1/keystores` waits for the key lock off the async worker.
//!
//! The VC adapters take the `TrackedKeys` lock in `membership_for_delete`,
//! the quiesce gate close and `delete_exported_keystore`. A keystore import
//! holds that lock across its file writes and fsyncs. The doubles here wait in
//! one of these calls, as on that lock, until the test releases it. These
//! calls share one limit with the remote-key calls (#1259).
//!
//! `end_delete_export` does not take that lock. The count of a DELETE ends on
//! the thread that drops its last handle.

mod common;

use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::State;
use axum::Json;
use common::*;
use parking_lot::Mutex;
use rvc_keymanager_api::error::ApiError;
use rvc_keymanager_api::handlers::{delete_keystores, import_remote_keys, AppState};
use rvc_keymanager_api::lifecycle::ConfigTouch;
use rvc_keymanager_api::traits::{
    DeleteKeystoreError, ExportedInterchange, ImportKeystoreError, KeystoreManager, Pubkey,
    QuiesceError, SigningQuiesce, SlashingProtection, SlashingProtectionError, ValidatorManager,
};
use rvc_keymanager_api::types::{
    DeleteKeystoresRequest, DeleteKeystoresResponse, DeleteStatus, ImportRemoteKeyStatus,
    ImportRemoteKeysRequest, RemoteKeyImport,
};
use rvc_keymanager_api::{DoppelgangerLifecycle, ImportKind};
use tokio::sync::Notify;

/// Bounds a channel wait so a broken test fails instead of hanging.
const HANG_GUARD: Duration = Duration::from_secs(5);

/// The call that waits for the test.
#[derive(Clone, Copy, PartialEq)]
enum Wait {
    Membership,
    Delete,
    Close,
    Nothing,
}

/// One wait point. Records whether each release came within [`HANG_GUARD`].
struct Gate {
    entered_tx: Mutex<mpsc::Sender<()>>,
    entered_rx: Arc<Mutex<mpsc::Receiver<()>>>,
    release_tx: mpsc::Sender<()>,
    release_rx: Mutex<mpsc::Receiver<()>>,
    releases: Mutex<Vec<bool>>,
}

impl Gate {
    fn new() -> Arc<Self> {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        Arc::new(Self {
            entered_tx: Mutex::new(entered_tx),
            entered_rx: Arc::new(Mutex::new(entered_rx)),
            release_tx,
            release_rx: Mutex::new(release_rx),
            releases: Mutex::new(Vec::new()),
        })
    }

    fn wait(&self) {
        self.entered_tx.lock().send(()).expect("the test holds the receiver");
        let released = self.release_rx.lock().recv_timeout(HANG_GUARD).is_ok();
        self.releases.lock().push(released);
    }

    /// Waits on the blocking pool, so this task needs a free async worker.
    async fn wait_for_entry(&self) {
        let entered = Arc::clone(&self.entered_rx);
        tokio::task::spawn_blocking(move || entered.lock().recv_timeout(HANG_GUARD))
            .await
            .expect("entry wait")
            .expect("the gated call did not start");
    }

    fn release(&self) {
        self.release_tx.send(()).expect("the gate holds the receiver");
    }

    fn releases(&self) -> Vec<bool> {
        self.releases.lock().clone()
    }
}

/// Holds one loaded key. The call that `wait` names waits on the gate.
/// Sends the members of each `end_delete_export`.
struct GatedKeystoreManager {
    keys: Mutex<Vec<Pubkey>>,
    gate: Arc<Gate>,
    wait: Wait,
    panic_on_delete: bool,
    panic_on_begin: bool,
    ended: Mutex<mpsc::Sender<Vec<Pubkey>>>,
}

impl GatedKeystoreManager {
    fn wait_if(&self, wait: Wait) {
        if self.wait == wait {
            self.gate.wait();
        }
    }
}

#[async_trait]
impl KeystoreManager for GatedKeystoreManager {
    fn list_keys(&self) -> Vec<Pubkey> {
        self.keys.lock().clone()
    }

    fn has_key(&self, pubkey: &Pubkey) -> bool {
        self.keys.lock().contains(pubkey)
    }

    async fn import_keystore(&self, _: &str, _: &str) -> Result<Pubkey, ImportKeystoreError> {
        Err(ImportKeystoreError::Io("not used".into()))
    }

    fn delete_keystore(&self, pubkey: &Pubkey) -> Result<bool, DeleteKeystoreError> {
        if self.panic_on_delete {
            panic!("injected keystore delete panic");
        }
        self.wait_if(Wait::Delete);
        let mut keys = self.keys.lock();
        let present = keys.contains(pubkey);
        keys.retain(|key| key != pubkey);
        Ok(present)
    }

    fn membership_for_delete(&self, candidates: &[Pubkey]) -> Vec<Pubkey> {
        self.wait_if(Wait::Membership);
        let keys = self.keys.lock();
        candidates.iter().copied().filter(|pubkey| keys.contains(pubkey)).collect()
    }

    fn begin_delete_export(&self, _: &[Pubkey]) {
        if self.panic_on_begin {
            panic!("injected begin_delete_export panic");
        }
    }

    fn end_delete_export(&self, members: &[Pubkey]) {
        let _ = self.ended.lock().send(members.to_vec());
    }
}

/// `close` waits on the gate when `wait` is [`Wait::Close`].
struct GatedQuiesce {
    gate: Arc<Gate>,
    wait: Wait,
    closed: Mutex<Vec<Pubkey>>,
}

#[async_trait]
impl SigningQuiesce for GatedQuiesce {
    async fn quiesce(&self, _: &Pubkey, _: Duration) -> Result<(), QuiesceError> {
        Ok(())
    }

    fn close(&self, pubkey: &Pubkey) {
        if self.wait == Wait::Close {
            self.gate.wait();
        }
        self.closed.lock().push(*pubkey);
    }
}

/// Every disable fails to persist.
struct FailingDisable;

impl ValidatorManager for FailingDisable {
    fn add_validator(&self, _: Pubkey, _: bool) -> Result<(), String> {
        Ok(())
    }

    fn remove_validator(&self, _: &Pubkey) -> Result<bool, String> {
        Ok(false)
    }

    fn set_validator_enabled(&self, _: &Pubkey, _: bool) -> Result<(), String> {
        Err("injected disable failure".into())
    }
}

/// The export never ends. Notifies when it starts.
struct StalledExport {
    started: Notify,
}

#[async_trait]
impl SlashingProtection for StalledExport {
    async fn import_interchange(&self, _: &str) -> Result<(), SlashingProtectionError> {
        Ok(())
    }

    async fn export_interchange(
        &self,
        _: &[Pubkey],
    ) -> Result<ExportedInterchange, SlashingProtectionError> {
        self.started.notify_one();
        std::future::pending().await
    }
}

struct Setup {
    wait: Wait,
    panic_on_delete: bool,
    panic_on_begin: bool,
    failing_disable: bool,
    slashing: Option<Arc<dyn SlashingProtection>>,
}

impl Setup {
    fn waiting_in(wait: Wait) -> Self {
        Self {
            wait,
            panic_on_delete: false,
            panic_on_begin: false,
            failing_disable: false,
            slashing: None,
        }
    }
}

struct Harness {
    app: TestApp,
    gate: Arc<Gate>,
    keystores: Arc<GatedKeystoreManager>,
    quiesce: Arc<GatedQuiesce>,
    ended: Arc<Mutex<mpsc::Receiver<Vec<Pubkey>>>>,
    state: Arc<AppState>,
}

impl Harness {
    fn new(setup: Setup) -> Self {
        let app = TestApp::new();
        app.validator_manager.validators.lock().push((test_pubkey(1), true));
        app.doppelganger_monitor.monitored.lock().push(test_pubkey(1));
        let gate = Gate::new();
        let (ended_tx, ended_rx) = mpsc::channel();
        let keystores = Arc::new(GatedKeystoreManager {
            keys: Mutex::new(vec![test_pubkey(1)]),
            gate: Arc::clone(&gate),
            wait: setup.wait,
            panic_on_delete: setup.panic_on_delete,
            panic_on_begin: setup.panic_on_begin,
            ended: Mutex::new(ended_tx),
        });
        let quiesce = Arc::new(GatedQuiesce {
            gate: Arc::clone(&gate),
            wait: setup.wait,
            closed: Mutex::new(Vec::new()),
        });
        let validator_manager: Arc<dyn ValidatorManager> = if setup.failing_disable {
            Arc::new(FailingDisable)
        } else {
            app.validator_manager.clone()
        };
        let doppelganger = DoppelgangerLifecycle::new(
            Duration::ZERO,
            app.doppelganger_monitor.clone(),
            validator_manager,
        )
        .with_signing_quiesce(Arc::clone(&quiesce) as _, Duration::from_secs(1));
        let state = Arc::new(AppState {
            keystore_manager: keystores.clone(),
            slashing_protection: setup.slashing.unwrap_or_else(|| app.slashing_protection.clone()),
            validator_manager: app.validator_manager.clone(),
            doppelganger: Arc::new(doppelganger),
            remote_key_manager: app.remote_key_manager.clone(),
            config_manager: app.config_manager.clone(),
            exit_manager: None,
            allow_insecure_remote_signer: true,
            attesting_enabled: app.attesting_enabled.clone(),
            attesting_enabled_gauge: common_metrics::Gauge::new("attesting_enabled", "test")
                .expect("gauge"),
            last_set_attesting_enabled: std::sync::Mutex::new(None),
            import_keystores_rate: std::sync::Mutex::new(std::collections::HashMap::new()),
            remote_key_limits: Default::default(),
        });
        Self { app, gate, keystores, quiesce, ended: Arc::new(Mutex::new(ended_rx)), state }
    }

    fn delete(&self) -> tokio::task::JoinHandle<Result<Json<DeleteKeystoresResponse>, ApiError>> {
        let request = DeleteKeystoresRequest { pubkeys: vec![format!("0x{}", test_pubkey_hex(1))] };
        tokio::spawn(delete_keystores(State(Arc::clone(&self.state)), Json(request)))
    }

    fn ended_now(&self) -> Option<Vec<Pubkey>> {
        self.ended.lock().try_recv().ok()
    }

    async fn wait_for_end(&self) -> Vec<Pubkey> {
        self.end_within_guard().await.expect("end_delete_export did not run")
    }

    async fn end_within_guard(&self) -> Option<Vec<Pubkey>> {
        let ended = Arc::clone(&self.ended);
        tokio::task::spawn_blocking(move || ended.lock().recv_timeout(HANG_GUARD).ok())
            .await
            .expect("end wait")
    }

    /// Returns after each section that holds `state_lock` when it is called.
    async fn after_state_lock(&self) {
        let doppelganger = Arc::clone(&self.state.doppelganger);
        tokio::task::spawn_blocking(move || {
            doppelganger.finish_delete(&test_pubkey(99), ImportKind::Local, ConfigTouch::Skip)
        })
        .await
        .expect("state_lock wait");
    }

    fn assert_deleted(&self) {
        assert!(self.keystores.keys.lock().is_empty(), "the keystore stayed");
        assert!(self.app.validator_manager.validators.lock().is_empty(), "the config row stayed");
        assert!(
            self.app.doppelganger_monitor.monitored.lock().is_empty(),
            "monitoring was not cancelled"
        );
    }
}

fn exported_pubkeys(response: &DeleteKeystoresResponse) -> Vec<String> {
    let json: serde_json::Value =
        serde_json::from_str(&response.slashing_protection).expect("interchange JSON");
    json["data"]
        .as_array()
        .expect("interchange data")
        .iter()
        .map(|record| record["pubkey"].as_str().expect("record pubkey").to_owned())
        .collect()
}

/// On a one-worker runtime, the test task runs and releases the DELETE while
/// the DELETE waits in the call that `wait` names.
async fn assert_delete_waits_off_the_async_worker(wait: Wait) {
    let h = Harness::new(Setup::waiting_in(wait));

    let delete = h.delete();
    h.gate.wait_for_entry().await;
    assert!(!delete.is_finished(), "the DELETE answered before the gated call ended");
    h.gate.release();
    let Json(response) = delete.await.expect("delete handler").expect("delete response");

    assert_eq!(h.gate.releases(), [true], "the DELETE held the only async worker");
    assert_eq!(response.data[0].status, DeleteStatus::Deleted);
    h.assert_deleted();
}

#[tokio::test(flavor = "current_thread")]
async fn keystore_delete_membership_waits_off_the_async_worker() {
    assert_delete_waits_off_the_async_worker(Wait::Membership).await;
}

#[tokio::test(flavor = "current_thread")]
async fn keystore_delete_waits_off_the_async_worker() {
    assert_delete_waits_off_the_async_worker(Wait::Delete).await;
}

/// A disable that was not persisted closes the signing gate of the key. The
/// close waits off the async worker, and the DELETE still fails.
#[tokio::test(flavor = "current_thread")]
async fn keystore_delete_close_after_a_failed_disable_waits_off_the_async_worker() {
    let h = Harness::new(Setup { failing_disable: true, ..Setup::waiting_in(Wait::Close) });

    let delete = h.delete();
    h.gate.wait_for_entry().await;
    h.gate.release();
    let result = delete.await.expect("delete handler");

    assert_eq!(h.gate.releases(), [true], "the DELETE held the only async worker");
    let Err(ApiError::Internal(message)) = result else {
        panic!("expected an internal error, got {result:?}");
    };
    assert_eq!(message, "validator disable was not persisted; no keystores deleted");
    assert_eq!(*h.quiesce.closed.lock(), [test_pubkey(1)]);
    assert_eq!(*h.keystores.keys.lock(), [test_pubkey(1)], "a keystore was deleted");
    assert_eq!(h.ended_now(), Some(vec![test_pubkey(1)]), "the count did not end before the error");
}

/// A disable that was not persisted closes the signing gate of each member
/// and deletes nothing.
#[tokio::test]
async fn a_failed_disable_closes_the_gate_and_deletes_nothing() {
    let h = Harness::new(Setup { failing_disable: true, ..Setup::waiting_in(Wait::Nothing) });

    let result = h.delete().await.expect("delete handler");

    let Err(ApiError::Internal(message)) = result else {
        panic!("expected an internal error, got {result:?}");
    };
    assert_eq!(message, "validator disable was not persisted; no keystores deleted");
    assert_eq!(*h.quiesce.closed.lock(), [test_pubkey(1)], "the signing gate stayed open");
    assert_eq!(*h.keystores.keys.lock(), [test_pubkey(1)], "a keystore was deleted");
    assert_eq!(h.ended_now(), Some(vec![test_pubkey(1)]), "the count did not end before the error");
}

/// With no wait, the DELETE result and the export are those of the handler
/// before the blocking tasks: the member snapshot reaches the adapter.
#[tokio::test]
async fn keystore_delete_result_and_export_are_unchanged() {
    let h = Harness::new(Setup::waiting_in(Wait::Nothing));

    let Json(response) = h.delete().await.expect("delete handler").expect("delete response");

    assert_eq!(response.data.len(), 1);
    assert_eq!(response.data[0].message, "");
    assert_eq!(response.data[0].status, DeleteStatus::Deleted);
    assert_eq!(exported_pubkeys(&response), [format!("0x{}", test_pubkey_hex(1))]);
    h.assert_deleted();
    assert_eq!(
        h.ended_now(),
        Some(vec![test_pubkey(1)]),
        "the count did not end before the response"
    );
    assert_eq!(h.ended_now(), None, "the count ended twice");
}

/// A client disconnect drops the handler while the delete waits. The delete
/// and its `finish_delete` run to their end in the blocking task, and the in-flight DELETE count drops
/// only after it.
#[tokio::test(flavor = "current_thread")]
async fn a_dropped_keystore_delete_still_finishes_its_teardown() {
    let h = Harness::new(Setup::waiting_in(Wait::Delete));

    let delete = h.delete();
    h.gate.wait_for_entry().await;
    delete.abort();
    assert!(delete.await.expect_err("the handler was aborted").is_cancelled());

    assert_eq!(h.ended_now(), None, "the in-flight count dropped before the delete ended");
    h.gate.release();
    assert_eq!(h.wait_for_end().await, [test_pubkey(1)]);
    h.after_state_lock().await;

    assert_eq!(h.gate.releases(), [true]);
    h.assert_deleted();
}

/// `fmt` output buffer for a thread-local subscriber.
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuf {
    /// Capture the `fmt` log of this thread until the guard drops.
    fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
        let logs = Self::default();
        let writer = logs.clone();
        let guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt().with_writer(move || writer.clone()).with_ansi(false).finish(),
        );
        (logs, guard)
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().clone()).expect("utf8 log")
    }
}

/// A panic in the blocking task is an error item with no detail, and the
/// in-flight DELETE count still drops. The server log gives the kind of the
/// failed task, and no part of the panic payload (#1168).
#[tokio::test(flavor = "current_thread")]
async fn a_panicked_keystore_delete_is_an_error_item() {
    let (logs, _log_guard) = LogBuf::capture();
    let h = Harness::new(Setup { panic_on_delete: true, ..Setup::waiting_in(Wait::Nothing) });

    let Json(response) = h.delete().await.expect("delete handler").expect("delete response");
    let text = logs.text();
    assert!(!text.contains("injected keystore delete panic"), "{text}");
    assert!(text.contains("keystore delete task") && text.contains(" panicked"), "{text}");

    assert_eq!(response.data.len(), 1);
    assert_eq!(response.data[0].status, DeleteStatus::Error);
    let message = &response.data[0].message;
    assert!(message.starts_with("key error (request_id="), "got {message:?}");
    assert!(!message.contains("injected keystore delete panic"), "got {message:?}");
    assert!(!message.contains("panicked"), "got {message:?}");
    assert_eq!(h.wait_for_end().await, [test_pubkey(1)]);
    assert_eq!(h.app.validator_manager.validators.lock().len(), 1, "the config row was removed");
}

/// A client disconnect drops the handler while the signing-gate close waits.
/// The in-flight count ends only after that close: a late close must not
/// quiesce a key that a later DELETE and re-import admitted.
#[tokio::test(flavor = "current_thread")]
async fn a_dropped_keystore_delete_ends_its_count_after_the_gate_close() {
    let h = Harness::new(Setup::waiting_in(Wait::Close));

    let delete = h.delete();
    h.gate.wait_for_entry().await;
    delete.abort();
    assert!(delete.await.expect_err("the handler was aborted").is_cancelled());

    assert_eq!(h.ended_now(), None, "the in-flight count ended before the gate close");
    h.gate.release();
    assert_eq!(h.wait_for_end().await, [test_pubkey(1)]);
    assert_eq!(*h.quiesce.closed.lock(), [test_pubkey(1)]);
    assert_eq!(*h.keystores.keys.lock(), [test_pubkey(1)], "a keystore was deleted");
}

/// A panic in `begin_delete_export` fails the DELETE, and the in-flight count
/// that `membership_for_delete` took still ends. The log gives the kind of the
/// failed task, and no part of the panic payload (#1168).
#[tokio::test(flavor = "current_thread")]
async fn a_panicked_begin_delete_export_still_ends_the_count() {
    let (logs, _log_guard) = LogBuf::capture();
    let h = Harness::new(Setup { panic_on_begin: true, ..Setup::waiting_in(Wait::Nothing) });

    let result = h.delete().await.expect("delete handler");
    let text = logs.text();
    assert!(!text.contains("injected begin_delete_export panic"), "{text}");
    assert!(
        text.lines().any(|l| l.contains("keystore delete membership task did not finish")
            && l.contains("kind=\"panicked\"")
            && l.contains("task_id=")),
        "{text}"
    );

    let Err(ApiError::Internal(message)) = result else {
        panic!("expected an internal error, got {result:?}");
    };
    assert_eq!(message, "keystore delete failed; no keystores deleted");
    assert_eq!(
        h.end_within_guard().await,
        Some(vec![test_pubkey(1)]),
        "the in-flight count leaked"
    );
    assert_eq!(*h.keystores.keys.lock(), [test_pubkey(1)], "a keystore was deleted");
    assert_eq!(*h.app.validator_manager.validators.lock(), [(test_pubkey(1), true)]);
}

// --- The key-set calls of a DELETE share one limit with the remote keys (#1259) ---

/// The handler spans whose blocking calls take a permit of the shared limit.
const KEY_SET_SPANS: &[&str] = &[
    "keymanager.delete_keystores",
    "keymanager.import_remote_keys",
    "keymanager.delete_remote_keys",
];

/// A step of a keystore DELETE that runs on the blocking pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Step {
    Membership,
    Close,
    Removal,
}

/// The holds of the steps, per key. The step of a key with no hold does not
/// wait.
#[derive(Default)]
struct Holds(Mutex<std::collections::HashMap<(Step, Pubkey), Arc<Hold>>>);

impl Holds {
    /// One hold for `step` of each key of `ids`.
    fn add(&self, step: Step, ids: impl IntoIterator<Item = u8>) -> Arc<Hold> {
        let hold = Arc::new(Hold::default());
        let mut holds = self.0.lock();
        for id in ids {
            holds.insert((step, test_pubkey(id)), Arc::clone(&hold));
        }
        hold
    }

    fn wait(&self, step: Step, pubkey: &Pubkey) {
        let hold = self.0.lock().get(&(step, *pubkey)).cloned();
        if let Some(hold) = hold {
            hold.hold();
        }
    }
}

/// Holds keys `1..=n`. Records each membership snapshot, and each count end
/// with the thread that ran it.
struct HeldKeys {
    keys: Mutex<Vec<Pubkey>>,
    holds: Arc<Holds>,
    snapshots: Mutex<Vec<Vec<Pubkey>>>,
    ends: Mutex<Vec<(Vec<Pubkey>, std::thread::ThreadId)>>,
}

impl HeldKeys {
    fn snapshot_of(&self, id: u8) -> bool {
        self.snapshots.lock().iter().any(|members| members.contains(&test_pubkey(id)))
    }

    /// The thread of each count end of key `id`.
    fn ends_of(&self, id: u8) -> Vec<std::thread::ThreadId> {
        let pubkey = test_pubkey(id);
        self.ends
            .lock()
            .iter()
            .filter(|(members, _)| members.contains(&pubkey))
            .map(|(_, thread)| *thread)
            .collect()
    }

    fn has(&self, id: u8) -> bool {
        self.keys.lock().contains(&test_pubkey(id))
    }
}

#[async_trait]
impl KeystoreManager for HeldKeys {
    fn list_keys(&self) -> Vec<Pubkey> {
        self.keys.lock().clone()
    }

    fn has_key(&self, pubkey: &Pubkey) -> bool {
        self.keys.lock().contains(pubkey)
    }

    async fn import_keystore(&self, _: &str, _: &str) -> Result<Pubkey, ImportKeystoreError> {
        Err(ImportKeystoreError::Io("not used".into()))
    }

    fn delete_keystore(&self, pubkey: &Pubkey) -> Result<bool, DeleteKeystoreError> {
        self.holds.wait(Step::Removal, pubkey);
        let mut keys = self.keys.lock();
        let present = keys.contains(pubkey);
        keys.retain(|key| key != pubkey);
        Ok(present)
    }

    fn membership_for_delete(&self, candidates: &[Pubkey]) -> Vec<Pubkey> {
        for pubkey in candidates {
            self.holds.wait(Step::Membership, pubkey);
        }
        let keys = self.keys.lock();
        let members: Vec<Pubkey> =
            candidates.iter().copied().filter(|pubkey| keys.contains(pubkey)).collect();
        self.snapshots.lock().push(members.clone());
        members
    }

    fn end_delete_export(&self, members: &[Pubkey]) {
        self.ends.lock().push((members.to_vec(), std::thread::current().id()));
    }
}

/// The gate close of a key waits on its hold. The drain of `endless_drain`
/// never ends.
struct HeldGate {
    holds: Arc<Holds>,
    closed: Mutex<Vec<Pubkey>>,
    endless_drain: Option<Pubkey>,
    drain_started: Notify,
}

#[async_trait]
impl SigningQuiesce for HeldGate {
    async fn quiesce(&self, _: &Pubkey, _: Duration) -> Result<(), QuiesceError> {
        Ok(())
    }

    fn close(&self, pubkey: &Pubkey) {
        self.holds.wait(Step::Close, pubkey);
        self.closed.lock().push(*pubkey);
    }

    async fn drain(&self, pubkey: &Pubkey, _: Duration) -> Result<(), QuiesceError> {
        if self.endless_drain != Some(*pubkey) {
            return Ok(());
        }
        self.drain_started.notify_one();
        std::future::pending().await
    }
}

#[derive(Default)]
struct LimitedSetup {
    /// The key whose drain never ends.
    endless_drain: Option<u8>,
    /// The export never ends.
    stalled_export: Option<Arc<StalledExport>>,
}

/// Keystore DELETEs and remote key imports on one state with the default
/// limit.
struct Limited {
    keys: Arc<HeldKeys>,
    holds: Arc<Holds>,
    gate: Arc<HeldGate>,
    remote: Arc<HeldRemoteKeyManager>,
    state: Arc<AppState>,
    _app: TestApp,
}

impl Limited {
    fn new(loaded: u8, setup: LimitedSetup) -> Self {
        let app = TestApp::new();
        let holds = Arc::new(Holds::default());
        let ids = 1..=loaded;
        for id in ids.clone() {
            app.validator_manager.validators.lock().push((test_pubkey(id), true));
        }
        let keys = Arc::new(HeldKeys {
            keys: Mutex::new(ids.map(test_pubkey).collect()),
            holds: Arc::clone(&holds),
            snapshots: Mutex::new(Vec::new()),
            ends: Mutex::new(Vec::new()),
        });
        let gate = Arc::new(HeldGate {
            holds: Arc::clone(&holds),
            closed: Mutex::new(Vec::new()),
            endless_drain: setup.endless_drain.map(test_pubkey),
            drain_started: Notify::new(),
        });
        let remote = Arc::new(HeldRemoteKeyManager::default());
        let doppelganger = DoppelgangerLifecycle::new(
            Duration::ZERO,
            app.doppelganger_monitor.clone(),
            app.validator_manager.clone(),
        )
        .with_signing_quiesce(Arc::clone(&gate) as _, Duration::from_secs(1));
        let slashing_protection: Arc<dyn SlashingProtection> = match setup.stalled_export {
            Some(export) => export,
            None => app.slashing_protection.clone(),
        };
        let state = Arc::new(AppState {
            keystore_manager: keys.clone(),
            slashing_protection,
            validator_manager: app.validator_manager.clone(),
            doppelganger: Arc::new(doppelganger),
            remote_key_manager: remote.clone(),
            config_manager: app.config_manager.clone(),
            exit_manager: None,
            allow_insecure_remote_signer: true,
            attesting_enabled: app.attesting_enabled.clone(),
            attesting_enabled_gauge: common_metrics::Gauge::new("attesting_enabled", "test")
                .expect("gauge"),
            last_set_attesting_enabled: std::sync::Mutex::new(None),
            import_keystores_rate: std::sync::Mutex::new(std::collections::HashMap::new()),
            remote_key_limits: Default::default(),
        });
        Self { keys, holds, gate, remote, state, _app: app }
    }

    fn delete(
        &self,
        id: u8,
    ) -> tokio::task::JoinHandle<Result<Json<DeleteKeystoresResponse>, ApiError>> {
        let request =
            DeleteKeystoresRequest { pubkeys: vec![format!("0x{}", test_pubkey_hex(id))] };
        tokio::spawn(delete_keystores(State(Arc::clone(&self.state)), Json(request)))
    }

    fn import_remote(&self, id: u8) -> tokio::task::JoinHandle<ImportRemoteKeyStatus> {
        let request = Json(ImportRemoteKeysRequest {
            remote_keys: vec![RemoteKeyImport {
                pubkey: format!("0x{}", test_pubkey_hex(id)),
                url: "https://8.8.8.8:9001".into(),
            }],
        });
        let state = Arc::clone(&self.state);
        tokio::spawn(async move {
            let Json(mut response) = import_remote_keys(State(state), request).await;
            response.data.remove(0).status
        })
    }
}

/// Waits on the blocking pool until `count` calls wait in `hold`, at most
/// [`HANG_GUARD`].
async fn inside_after(hold: &Arc<Hold>, count: usize) -> usize {
    inside_within(hold, count, HANG_GUARD).await
}

/// Waits on the blocking pool until `count` calls wait in `hold`, at most
/// `limit`.
async fn inside_within(hold: &Arc<Hold>, count: usize, limit: Duration) -> usize {
    let hold = Arc::clone(hold);
    tokio::task::spawn_blocking(move || hold.wait_for_inside(count, limit))
        .await
        .expect("hold wait task")
}

async fn assert_deleted(
    delete: tokio::task::JoinHandle<Result<Json<DeleteKeystoresResponse>, ApiError>>,
) {
    let joined = tokio::time::timeout(HANG_GUARD, delete).await.expect("the DELETE hung");
    let Json(response) = joined.expect("delete handler").expect("delete response");
    assert_eq!(response.data[0].status, DeleteStatus::Deleted, "{response:?}");
}

async fn assert_cancelled(
    delete: tokio::task::JoinHandle<Result<Json<DeleteKeystoresResponse>, ApiError>>,
) {
    delete.abort();
    assert!(delete.await.expect_err("the handler was aborted").is_cancelled());
}

/// Five DELETEs of five keys wait in `step`. Only the limit of calls runs on
/// the blocking pool, and the settle window starts after that many calls wait
/// in the step. Each DELETE over the limit completes after the hold opens.
async fn assert_deletes_held_in_a_step_stay_at_the_limit(step: Step) {
    let (calls, _guard) = BlockingCalls::install(KEY_SET_SPANS);
    let h = Limited::new(5, LimitedSetup::default());
    let hold = h.holds.add(step, 1..=5);

    let deletes: Vec<_> = (1..=5).map(|id| h.delete(id)).collect();
    assert_eq!(inside_after(&hold, LIMIT).await, LIMIT, "the limit did not start");
    assert_eq!(running_after(&calls, LIMIT, SETTLE).await, LIMIT, "a call over the limit started");
    assert_eq!(
        inside_within(&hold, LIMIT + 1, SETTLE).await,
        LIMIT,
        "a call over the limit waits in {step:?}"
    );

    hold.open();
    for delete in deletes {
        assert_deleted(delete).await;
    }
    assert_eq!(calls.peak(), LIMIT, "more calls than the limit ran on the blocking pool");
    assert!(h.keys.keys.lock().is_empty(), "a keystore stayed");
}

#[tokio::test(flavor = "current_thread")]
async fn keystore_deletes_held_in_the_membership_snapshot_stay_at_the_limit() {
    assert_deletes_held_in_a_step_stay_at_the_limit(Step::Membership).await;
}

#[tokio::test(flavor = "current_thread")]
async fn keystore_deletes_held_in_the_gate_close_stay_at_the_limit() {
    assert_deletes_held_in_a_step_stay_at_the_limit(Step::Close).await;
}

#[tokio::test(flavor = "current_thread")]
async fn keystore_deletes_held_in_the_removal_stay_at_the_limit() {
    assert_deletes_held_in_a_step_stay_at_the_limit(Step::Removal).await;
}

/// Two DELETEs wait in their removal. A third DELETE waits for a permit
/// before its membership snapshot: all steps take a permit of one limit.
#[tokio::test(flavor = "current_thread")]
async fn a_keystore_delete_waits_for_a_permit_that_another_step_holds() {
    let (calls, _guard) = BlockingCalls::install(KEY_SET_SPANS);
    let h = Limited::new(3, LimitedSetup::default());
    let removal = h.holds.add(Step::Removal, [1, 2]);
    let held = [h.delete(1), h.delete(2)];
    assert_eq!(inside_after(&removal, LIMIT).await, LIMIT, "the removals did not start");

    let next = h.delete(3);
    assert_eq!(running_after(&calls, LIMIT, SETTLE).await, LIMIT, "a call over the limit started");
    assert!(!h.keys.snapshot_of(3), "the membership snapshot ran over the limit");

    removal.open();
    for delete in held.into_iter().chain([next]) {
        assert_deleted(delete).await;
    }
    assert_eq!(calls.peak(), LIMIT);
}

/// Two remote key imports hold every permit. A keystore DELETE waits for one.
#[tokio::test(flavor = "current_thread")]
async fn a_keystore_delete_waits_while_remote_key_calls_hold_every_permit() {
    let (calls, _guard) = BlockingCalls::install(KEY_SET_SPANS);
    let h = Limited::new(1, LimitedSetup::default());
    let imports = [h.import_remote(50), h.import_remote(51)];
    assert_eq!(
        running_after(&calls, LIMIT - 1, HANG_GUARD).await,
        LIMIT,
        "the imports did not start"
    );

    let delete = h.delete(1);
    assert_eq!(running_after(&calls, LIMIT, SETTLE).await, LIMIT, "a call over the limit started");
    assert!(!h.keys.snapshot_of(1), "the keystore DELETE did not wait for a permit");

    h.remote.open();
    for import in imports {
        let status = tokio::time::timeout(HANG_GUARD, import).await.expect("import hung");
        assert_eq!(status.expect("import task"), ImportRemoteKeyStatus::Imported);
    }
    assert_deleted(delete).await;
    assert_eq!(calls.peak(), LIMIT);
}

// --- The count of a cancelled DELETE ends exactly once (#1259) ---

/// A DELETE that waits for a permit before its membership snapshot has no
/// count. A cancel there ends no count.
#[tokio::test(flavor = "current_thread")]
async fn a_keystore_delete_cancelled_before_its_snapshot_ends_no_count() {
    let (calls, _guard) = BlockingCalls::install(KEY_SET_SPANS);
    let h = Limited::new(3, LimitedSetup::default());
    let removal = h.holds.add(Step::Removal, [1, 2]);
    let held = [h.delete(1), h.delete(2)];
    assert_eq!(inside_after(&removal, LIMIT).await, LIMIT);
    let cancelled = h.delete(3);
    assert_eq!(running_after(&calls, LIMIT, SETTLE).await, LIMIT);

    assert_cancelled(cancelled).await;
    removal.open();
    for delete in held {
        assert_deleted(delete).await;
    }

    assert!(!h.keys.snapshot_of(3), "the cancelled DELETE took a snapshot");
    assert_eq!(h.keys.ends_of(3), [], "a count that was not taken ended");
    assert!(h.keys.has(3), "the cancelled DELETE removed its keystore");
}

/// The DELETE of key 3 ends `after`, then waits for the permit of its next
/// step while two other DELETEs hold every permit, and is cancelled. Its
/// count ends one time, on the thread that drops the handler, when it is
/// dropped.
async fn assert_a_cancel_in_a_permit_wait_ends_the_count_once(after: Step) {
    let test_thread = std::thread::current().id();
    let (calls, _guard) = BlockingCalls::install(KEY_SET_SPANS);
    let h = Limited::new(3, LimitedSetup::default());
    let first_hold = h.holds.add(Step::Removal, [1]);
    let second_hold = h.holds.add(Step::Membership, [2]);
    let before = h.holds.add(after, [3]);

    let first = h.delete(1);
    assert_eq!(inside_after(&first_hold, 1).await, 1);
    let cancelled = h.delete(3);
    assert_eq!(inside_after(&before, 1).await, 1);
    // Waits for the permit of the DELETE of key 3, gets it first and keeps it.
    let second = h.delete(2);
    assert_eq!(running_after(&calls, LIMIT, SETTLE).await, LIMIT);
    before.open();
    assert_eq!(inside_after(&second_hold, 1).await, 1, "the second DELETE did not get the permit");
    assert_eq!(running_after(&calls, LIMIT, SETTLE).await, LIMIT, "a call over the limit started");
    assert_eq!(h.keys.ends_of(3), [], "the count ended before the cancel");

    assert_cancelled(cancelled).await;
    assert_eq!(
        h.keys.ends_of(3),
        [test_thread],
        "the count did not end one time when the handler was dropped"
    );

    first_hold.open();
    second_hold.open();
    for delete in [first, second] {
        assert_deleted(delete).await;
    }
    assert_eq!(h.keys.ends_of(3).len(), 1, "the count ended again");
    assert!(h.keys.has(3), "the cancelled DELETE removed its keystore");
    if after == Step::Membership {
        let closed = h.gate.closed.lock().contains(&test_pubkey(3));
        assert!(!closed, "the gate close ran after the cancel");
    }
    assert_eq!(calls.peak(), LIMIT);
}

#[tokio::test(flavor = "current_thread")]
async fn a_keystore_delete_cancelled_in_its_gate_close_permit_wait_ends_its_count_once() {
    assert_a_cancel_in_a_permit_wait_ends_the_count_once(Step::Membership).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_keystore_delete_cancelled_in_its_removal_permit_wait_ends_its_count_once() {
    assert_a_cancel_in_a_permit_wait_ends_the_count_once(Step::Close).await;
}

/// The count of a DELETE dropped at an await ends one time, when the handler
/// is dropped, on the thread that drops it.
async fn assert_a_drop_at_an_await_ends_the_count_once(h: &Limited, cancelled: DeleteHandle) {
    let test_thread = std::thread::current().id();
    assert_eq!(h.keys.ends_of(1), [], "the count ended before the cancel");

    assert_cancelled(cancelled).await;
    assert_eq!(
        h.keys.ends_of(1),
        [test_thread],
        "the count did not end one time when the handler was dropped"
    );
    tokio::task::spawn_blocking(|| ()).await.expect("blocking round trip");
    tokio::task::yield_now().await;
    assert_eq!(h.keys.ends_of(1).len(), 1, "the count ended again");
    assert!(h.keys.has(1), "the cancelled DELETE removed its keystore");
}

type DeleteHandle = tokio::task::JoinHandle<Result<Json<DeleteKeystoresResponse>, ApiError>>;

#[tokio::test(flavor = "current_thread")]
async fn a_keystore_delete_dropped_in_its_drain_ends_its_count_once() {
    let h = Limited::new(1, LimitedSetup { endless_drain: Some(1), ..LimitedSetup::default() });
    let delete = h.delete(1);
    h.gate.drain_started.notified().await;
    assert_a_drop_at_an_await_ends_the_count_once(&h, delete).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_keystore_delete_dropped_in_its_export_ends_its_count_once() {
    let export = Arc::new(StalledExport { started: Notify::new() });
    let h = Limited::new(
        1,
        LimitedSetup { stalled_export: Some(Arc::clone(&export)), ..LimitedSetup::default() },
    );
    let delete = h.delete(1);
    export.started.notified().await;
    assert_a_drop_at_an_await_ends_the_count_once(&h, delete).await;
}
