//! Re-admission clears quiescence only after a successful keystore import.
//! DELETE's quiesce insert shares the adapter's `tracked_keys` lock.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::extract::{Json, State};
use axum::http::HeaderMap;
use crypto::{
    CompositeSigner, EncryptionKdf, KeyManager, Keystore, LocalSigner, PublicKey, SecretKey,
};
use doppelganger::{
    DoppelgangerDisabledByOperator, ForwardWindowMachine, ForwardWindowStatus, MonotonicEpochClock,
    SigningEnablement, ValidatorLivenessData,
};
use eth_types::{Epoch, ForkSchedule, Root, SLOTS_PER_EPOCH, SLOT_DURATION_MS};
use keymanager_api::error::ApiError;
use keymanager_api::handlers::{delete_keystores, import_keystores, AppState};
use keymanager_api::traits::{
    DeleteRemoteKeyError, DoppelgangerMonitor, ExportedInterchange, ImportRemoteKeyError,
    KeystoreManager, Pubkey, QuiesceError, RemoteKeyManager, SigningQuiesce, SlashingProtection,
    SlashingProtectionError, ValidatorConfigManager, ValidatorManager,
};
use keymanager_api::types::{
    DeleteKeystoresRequest, DeleteKeystoresResponse, DeleteStatus, ImportKeystoresRequest,
    ImportKeystoresResponse, ImportStatus,
};
use keymanager_api::DoppelgangerLifecycle;
use signer::{PreReserveBarrier, SignerError, SignerService, ValidatorSigner};
use slashing::SlashingDb;
use tempfile::TempDir;
use tokio::sync::{watch, Notify};
use validator_store::ValidatorStore;

use super::pubkey_hex;
use super::{
    DoppelgangerDisabledMonitor, ForwardWindowMonitor, KeystoreManagerAdapter,
    SlashingProtectionAdapter, ValidatorManagerAdapter,
};
use crate::deletion_denylist::DeletionDenylist;
use crate::key_admission::KeyAdmissionService;
use crate::orchestrator::PubkeyMap;
use crate::quiesce::{QuiesceRegistry, QuiescingEnablement, SigningQuiesceAdapter};

const GVR: Root = [0x11; 32];
const PASSWORD: &str = "testpass";
const ITERATIONS: usize = 50;

struct Park {
    holding: std::sync::atomic::AtomicBool,
    release_flag: std::sync::atomic::AtomicBool,
    entered: Notify,
    release: Notify,
}

impl Park {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            holding: std::sync::atomic::AtomicBool::new(false),
            release_flag: std::sync::atomic::AtomicBool::new(false),
            entered: Notify::new(),
            release: Notify::new(),
        })
    }

    async fn wait_until_holding(&self) {
        loop {
            if self.holding.load(Ordering::Acquire) {
                return;
            }
            let notified = self.entered.notified();
            if self.holding.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    fn release(&self) {
        self.release_flag.store(true, Ordering::Release);
        self.release.notify_waiters();
    }
}

#[async_trait]
impl PreReserveBarrier for Park {
    async fn wait(&self) {
        self.holding.store(true, Ordering::Release);
        self.entered.notify_waiters();
        loop {
            if self.release_flag.load(Ordering::Acquire) {
                return;
            }
            let notified = self.release.notified();
            if self.release_flag.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}

struct NoopRemote;
impl RemoteKeyManager for NoopRemote {
    fn list_remote_keys(&self) -> Vec<(Pubkey, String)> {
        vec![]
    }
    fn has_remote_key(&self, _: &Pubkey) -> bool {
        false
    }
    fn import_remote_key(&self, _: Pubkey, _: String) -> Result<(), ImportRemoteKeyError> {
        Ok(())
    }
    fn delete_remote_key(&self, _: &Pubkey) -> Result<bool, DeleteRemoteKeyError> {
        Ok(false)
    }
}

struct NoopConfig;
impl ValidatorConfigManager for NoopConfig {
    fn get_fee_recipient(&self, _: &Pubkey) -> Result<[u8; 20], ApiError> {
        Err(ApiError::NotFound("not found".into()))
    }
    fn set_fee_recipient(&self, _: &Pubkey, _: [u8; 20]) -> Result<(), ApiError> {
        Ok(())
    }
    fn delete_fee_recipient(&self, _: &Pubkey) -> Result<(), ApiError> {
        Ok(())
    }
    fn get_gas_limit(&self, _: &Pubkey) -> Result<u64, ApiError> {
        Err(ApiError::NotFound("not found".into()))
    }
    fn set_gas_limit(&self, _: &Pubkey, _: u64) -> Result<(), ApiError> {
        Ok(())
    }
    fn delete_gas_limit(&self, _: &Pubkey) -> Result<(), ApiError> {
        Ok(())
    }
    fn get_graffiti(&self, _: &Pubkey) -> Result<String, ApiError> {
        Ok(String::new())
    }
    fn set_graffiti(&self, _: &Pubkey, _: &str) -> Result<(), ApiError> {
        Ok(())
    }
    fn delete_graffiti(&self, _: &Pubkey) -> Result<(), ApiError> {
        Ok(())
    }
}

struct Harness {
    pk: Pubkey,
    public: PublicKey,
    json: String,
    adapter: Arc<KeystoreManagerAdapter>,
    registry: Arc<QuiesceRegistry>,
    quiesce: Arc<SigningQuiesceAdapter>,
    signer: Arc<SignerService>,
    gate: Arc<QuiescingEnablement>,
    store: Arc<ValidatorStore>,
    state: Arc<AppState>,
    machine: Option<Arc<ForwardWindowMachine>>,
    /// The lifecycle's monitor when `doppelganger` is on.
    window_monitor: Option<Arc<ForwardWindowMonitor>>,
    clock: Option<Arc<MonotonicEpochClock>>,
    denylist: Arc<DeletionDenylist>,
    fork: ForkSchedule,
    park: Option<Arc<Park>>,
    export_stall: Option<Arc<SecondExportStall>>,
    export_entered: Option<Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
    export_release: Option<std::sync::mpsc::Sender<()>>,
    _dir: TempDir,
}

/// Blocks inside the second `export_interchange` until the test sends on the release channel.
struct SecondExportStall {
    inner: SlashingProtectionAdapter,
    calls: AtomicU32,
    entered_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    release_rx: Mutex<std::sync::mpsc::Receiver<()>>,
    captured: Mutex<Option<String>>,
}

impl SecondExportStall {
    fn new(
        inner: SlashingProtectionAdapter,
    ) -> (Arc<Self>, std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let stall = Arc::new(Self {
            inner,
            calls: AtomicU32::new(0),
            entered_tx: Mutex::new(Some(entered_tx)),
            release_rx: Mutex::new(release_rx),
            captured: Mutex::new(None),
        });
        (stall, entered_rx, release_tx)
    }
}

#[async_trait]
impl SlashingProtection for SecondExportStall {
    async fn import_interchange(&self, json: &str) -> Result<(), SlashingProtectionError> {
        self.inner.import_interchange(json).await
    }

    async fn export_interchange(
        &self,
        pubkeys: &[Pubkey],
    ) -> Result<ExportedInterchange, SlashingProtectionError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if n == 1 {
            if let Some(tx) = self.entered_tx.lock().expect("entered").take() {
                let _ = tx.send(());
            }
            let _ = self.release_rx.lock().expect("release").recv_timeout(Duration::from_secs(15));
        }
        let exported = self.inner.export_interchange(pubkeys).await?;
        if n == 1 {
            *self.captured.lock().expect("captured") = Some(exported.json.clone());
        }
        Ok(exported)
    }
}

struct Build {
    doppelganger: bool,
    drain: Duration,
    park: bool,
    stall_second_export: bool,
}

fn clock_at(epoch: u64) -> Arc<MonotonicEpochClock> {
    let genesis = 1_700_000_000u64;
    let secs = epoch * SLOTS_PER_EPOCH * SLOT_DURATION_MS / 1000;
    Arc::new(MonotonicEpochClock::with_start_time(genesis, Instant::now(), genesis + secs, 12_000))
}

fn build(opts: Build) -> Harness {
    let secret = SecretKey::generate();
    let public = secret.public_key();
    let pk = public.to_bytes();
    let keystore = Keystore::encrypt(
        &secret,
        PASSWORD.as_bytes(),
        "m/12381/3600/0/0/0",
        EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    let json = serde_json::to_string(&keystore).expect("keystore json");

    let dir = TempDir::new().expect("tempdir");
    let composite = Arc::new(CompositeSigner::new(LocalSigner::new(KeyManager::new())));
    let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
    db.set_genesis_validators_root(&GVR).expect("gvr");
    let denylist = Arc::new(DeletionDenylist::load(dir.path()).expect("denylist"));
    let pubkey_map: PubkeyMap =
        Arc::new(parking_lot::RwLock::new(std::collections::HashMap::new()));
    let (key_gen_tx, _rx) = watch::channel(0u64);
    let store = Arc::new(ValidatorStore::new([1u8; 20], 30_000_000));
    let registry = Arc::new(QuiesceRegistry::new());

    let machine;
    let clock;
    let inner: Arc<dyn SigningEnablement>;
    if opts.doppelganger {
        let epoch_clock = clock_at(5);
        let reader: Arc<dyn slashing::SlashingDbReader> = Arc::clone(&db) as _;
        let window = Arc::new(ForwardWindowMachine::new(reader, 1, GVR));
        inner = Arc::clone(&window) as _;
        machine = Some(window);
        clock = Some(epoch_clock);
    } else {
        machine = None;
        clock = None;
        inner = Arc::new(DoppelgangerDisabledByOperator);
    };

    let admissions = Arc::new(KeyAdmissionService::new(
        Arc::clone(&pubkey_map),
        key_gen_tx.clone(),
        Arc::clone(&composite),
        Arc::clone(&store),
        Arc::clone(&denylist),
        machine.clone(),
        clock.clone().unwrap_or_else(|| Arc::new(MonotonicEpochClock::new(0, 12_000))),
    ));
    let adapter = Arc::new(
        KeystoreManagerAdapter::new(
            dir.path().to_path_buf(),
            Arc::clone(&composite),
            pubkey_map,
            key_gen_tx,
        )
        .with_denylist(Arc::clone(&denylist))
        .with_admission_service(admissions)
        .with_quiesce_registry(Arc::clone(&registry)),
    );

    let gate = Arc::new(QuiescingEnablement::new(inner, Arc::clone(&registry)));
    let enablement: Arc<dyn SigningEnablement> = Arc::clone(&gate) as _;
    let signer = Arc::new(
        SignerService::for_test(Arc::clone(&composite), Arc::clone(&db))
            .with_enablement(enablement),
    );
    let park = if opts.park {
        let park = Park::new();
        signer.set_pre_reserve_barrier(Some(Arc::clone(&park) as Arc<dyn PreReserveBarrier>));
        Some(park)
    } else {
        None
    };

    let quiesce = Arc::new(
        SigningQuiesceAdapter::new(
            Arc::clone(&registry),
            Arc::clone(&signer),
            &crate::metrics::RvcMetrics::for_test(),
        )
        .with_keystore_membership(Arc::clone(&adapter.tracked_keys), composite),
    );

    let window_monitor = machine.as_ref().map(|machine| {
        let clock = Arc::clone(clock.as_ref().expect("clock"));
        let epoch_provider: Arc<dyn Fn() -> Epoch + Send + Sync> =
            Arc::new(move || clock.current_epoch());
        Arc::new(ForwardWindowMonitor::new(Arc::clone(machine), epoch_provider))
    });
    let monitor: Arc<dyn DoppelgangerMonitor> = match &window_monitor {
        Some(monitor) => Arc::clone(monitor) as _,
        None => Arc::new(DoppelgangerDisabledMonitor::new()),
    };
    let vm = Arc::new(ValidatorManagerAdapter::new(Arc::clone(&store)));
    let vm_dyn: Arc<dyn ValidatorManager> = vm;
    let window = if opts.doppelganger { Duration::from_secs(3_600) } else { Duration::ZERO };
    let slashing = SlashingProtectionAdapter::new_in_free_window(Arc::clone(&db), GVR);
    let export_stall;
    let export_entered;
    let export_release;
    let slashing_protection: Arc<dyn SlashingProtection>;
    if opts.stall_second_export {
        let (stall, entered_rx, release_tx) = SecondExportStall::new(slashing);
        slashing_protection = Arc::clone(&stall) as _;
        export_entered = Some(Mutex::new(Some(entered_rx)));
        export_release = Some(release_tx);
        export_stall = Some(stall);
    } else {
        slashing_protection = Arc::new(slashing);
        export_stall = None;
        export_entered = None;
        export_release = None;
    }
    let state = Arc::new(AppState {
        keystore_manager: Arc::clone(&adapter) as Arc<dyn KeystoreManager>,
        slashing_protection,
        doppelganger: Arc::new(
            DoppelgangerLifecycle::new(window, monitor, Arc::clone(&vm_dyn))
                .with_signing_quiesce(Arc::clone(&quiesce) as _, opts.drain),
        ),
        validator_manager: vm_dyn,
        remote_key_manager: Arc::new(NoopRemote),
        config_manager: Arc::new(NoopConfig),
        exit_manager: None,
        allow_insecure_remote_signer: false,
        attesting_enabled: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        attesting_enabled_gauge: crate::metrics::RvcMetrics::for_test().attesting_enabled,
        last_set_attesting_enabled: Mutex::new(None),
        import_keystores_rate: Mutex::new(std::collections::HashMap::new()),
        remote_key_limits: Default::default(),
    });

    Harness {
        pk,
        public,
        json,
        adapter,
        registry,
        quiesce,
        signer,
        gate,
        store,
        state,
        machine,
        window_monitor,
        clock,
        denylist,
        fork: ForkSchedule::unscheduled_gloas(),
        park,
        export_stall,
        export_entered,
        export_release,
        _dir: dir,
    }
}

async fn import_one(
    state: &Arc<AppState>,
    json: &str,
    slashing: Option<String>,
) -> ImportKeystoresResponse {
    let Json(resp) = import_keystores(
        State(Arc::clone(state)),
        HeaderMap::new(),
        Json(ImportKeystoresRequest {
            keystores: vec![json.to_string()],
            passwords: vec![PASSWORD.to_string()],
            slashing_protection: slashing,
        }),
    )
    .await
    .expect("import request");
    resp
}

async fn delete_one(
    state: &Arc<AppState>,
    pk: &Pubkey,
) -> Result<DeleteKeystoresResponse, ApiError> {
    delete_keystores(
        State(Arc::clone(state)),
        Json(DeleteKeystoresRequest { pubkeys: vec![pubkey_hex(*pk)] }),
    )
    .await
    .map(|Json(resp)| resp)
}

async fn sign(h: &Harness, slot: u64) -> Result<crypto::Signature, SignerError> {
    h.signer.sign_block(&[0xab; 32], slot, &h.public, &h.fork, &GVR).await
}

async fn assert_refused(h: &Harness, slot: u64) {
    let result = sign(h, slot).await;
    assert!(
        matches!(result, Err(SignerError::BlockedByDoppelganger)),
        "signing must be refused, got {result:?}"
    );
}

fn assert_disabled(store: &ValidatorStore, pk: &Pubkey) {
    let config = store.get_config(pk).expect("validator remains after a failed delete");
    assert!(!config.enabled, "failed delete must leave the validator disabled");
}

fn satisfy_window(machine: &ForwardWindowMachine, clock: &MonotonicEpochClock, pk: &PublicKey) {
    let now = clock.current_epoch();
    let index = hex::encode(pk.to_bytes());
    for epoch in now.saturating_sub(1)..=now.saturating_add(2) {
        let missing = machine.observe_liveness(
            epoch,
            &[ValidatorLivenessData { index: index.clone(), is_live: false }],
            epoch + 1,
            doppelganger::CLOSED_EPOCH_SLOT,
        );
        assert!(missing.is_empty(), "observe epoch {epoch} left keys unobserved: {missing:?}");
    }
    let _ = machine.statuses(now.saturating_add(4), 0);
    assert_eq!(machine.status(pk), ForwardWindowStatus::Safe, "doppelganger window must open");
}

fn hook_pair(
) -> (Arc<dyn Fn() + Send + Sync>, std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(parking_lot::Mutex::new(release_rx));
    let hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        entered_tx.send(()).expect("observer alive");
        release_rx.lock().recv_timeout(Duration::from_secs(15)).expect("hook released");
    });
    (hook, entered_rx, release_tx)
}

async fn wait_entered(rx: std::sync::mpsc::Receiver<()>, what: &str) {
    tokio::time::timeout(
        Duration::from_secs(9),
        tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(8))),
    )
    .await
    .unwrap_or_else(|_| panic!("{what} wait hung"))
    .unwrap_or_else(|_| panic!("{what} wait task"))
    .unwrap_or_else(|_| panic!("{what} was not reached"));
}

async fn wait_contended(keys: Arc<crate::quiesce::TrackedKeys>, before: u64) {
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || {
            keys.wait_until_contended(before);
        }),
    )
    .await
    .expect("DELETE did not block on tracked_keys")
    .expect("contended wait");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_then_reimport_signs_again_without_restart() {
    let h = build(Build {
        doppelganger: true,
        drain: Duration::from_secs(2),
        park: false,
        stall_second_export: false,
    });
    let imported = import_one(&h.state, &h.json, None).await;
    assert_eq!(imported.data[0].status, ImportStatus::Imported);
    assert!(!h.registry.contains(&h.pk), "a fresh import is not quiesced");

    let deleted = delete_one(&h.state, &h.pk).await.expect("delete");
    assert_eq!(deleted.data[0].status, DeleteStatus::Deleted);
    assert!(!h.adapter.has_key(&h.pk));
    assert!(h.registry.contains(&h.pk), "successful delete leaves the key quiesced");

    let again = import_one(&h.state, &h.json, Some(deleted.slashing_protection)).await;
    assert_eq!(again.data[0].status, ImportStatus::Imported, "re-import after delete: {again:?}");
    assert!(h.adapter.has_key(&h.pk));
    assert!(!h.registry.contains(&h.pk), "successful re-import clears quiescence");
    let machine = h.machine.as_ref().expect("doppelganger on");
    assert_eq!(machine.status(&h.public), ForwardWindowStatus::Pending);
    assert_refused(&h, 3).await;

    satisfy_window(machine, h.clock.as_ref().expect("clock"), &h.public);
    sign(&h, 4).await.expect("signing succeeds after the doppelganger window, without a restart");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reimport_is_still_subject_to_doppelganger() {
    let h = build(Build {
        doppelganger: true,
        drain: Duration::from_secs(2),
        park: false,
        stall_second_export: false,
    });
    let imported = import_one(&h.state, &h.json, None).await;
    assert_eq!(imported.data[0].status, ImportStatus::Imported);
    let deleted = delete_one(&h.state, &h.pk).await.expect("delete");
    assert_eq!(deleted.data[0].status, DeleteStatus::Deleted);

    let again = import_one(&h.state, &h.json, Some(deleted.slashing_protection)).await;
    assert_eq!(again.data[0].status, ImportStatus::Imported);
    assert!(!h.registry.contains(&h.pk), "quiescence cleared");
    let machine = h.machine.as_ref().expect("doppelganger on");
    assert_eq!(
        machine.status(&h.public),
        ForwardWindowStatus::Pending,
        "re-import must enter a fresh doppelganger window"
    );
    assert!(!h.gate.is_signing_enabled(&h.public), "inner gate stays closed during the window");
    assert_refused(&h, 5).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_quiesce_between_admit_and_readmit_is_not_erased() {
    let h = build(Build {
        doppelganger: false,
        drain: Duration::from_secs(2),
        park: false,
        stall_second_export: false,
    });
    h.registry.insert(&h.pk);

    let (admit_hook, admit_rx, admit_release) = hook_pair();
    let (readmit_hook, readmit_rx, readmit_release) = hook_pair();
    let (insert_hook, insert_rx, insert_release) = hook_pair();
    h.adapter.set_after_admit_hook(admit_hook);
    h.adapter.set_after_readmit_hook(readmit_hook);
    h.quiesce.set_after_insert_hook(insert_hook);

    let state = Arc::clone(&h.state);
    let json = h.json.clone();
    let import_task = tokio::spawn(async move { import_one(&state, &json, None).await });
    wait_entered(admit_rx, "after admit").await;
    assert!(h.adapter.has_key(&h.pk), "admit has installed the key");
    assert!(h.registry.contains(&h.pk), "readmit has not run yet");
    assert_eq!(h.quiesce.quiesce_inserts(), 0);

    let before = h.adapter.tracked_keys.contended();
    let state = Arc::clone(&h.state);
    let pk = h.pk;
    let delete_task = tokio::spawn(async move { delete_one(&state, &pk).await });
    wait_contended(Arc::clone(&h.adapter.tracked_keys), before).await;
    assert_eq!(h.quiesce.quiesce_inserts(), 0, "quiesce insert must wait for tracked_keys");

    admit_release.send(()).expect("release admit hook");
    wait_entered(readmit_rx, "after readmit").await;
    assert!(
        !h.registry.contains(&h.pk),
        "readmit cleared the quiescence inserted before this import"
    );
    assert_eq!(h.quiesce.quiesce_inserts(), 0, "DELETE still has not inserted");
    assert!(h.adapter.has_key(&h.pk));

    readmit_release.send(()).expect("release readmit hook");
    wait_entered(insert_rx, "quiesce insert").await;
    assert_eq!(h.quiesce.quiesce_inserts(), 1);
    assert!(h.registry.contains(&h.pk), "DELETE's insert survived readmit");
    assert!(h.adapter.has_key(&h.pk), "delete_keystore has not run yet");
    assert_refused(&h, 8).await;

    insert_release.send(()).expect("release insert hook");
    let imported = import_task.await.expect("import join");
    assert_eq!(imported.data[0].status, ImportStatus::Imported, "{imported:?}");
    let deleted = delete_task.await.expect("delete join").expect("delete");
    assert_eq!(deleted.data[0].status, DeleteStatus::Deleted, "{deleted:?}");
    assert!(!h.adapter.has_key(&h.pk));
    assert!(h.registry.contains(&h.pk), "nothing erased the quiescence DELETE inserted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_reimport_leaves_the_key_quiesced() {
    let h = build(Build {
        doppelganger: false,
        drain: Duration::from_secs(2),
        park: false,
        stall_second_export: false,
    });
    let imported = import_one(&h.state, &h.json, None).await;
    assert_eq!(imported.data[0].status, ImportStatus::Imported);
    let deleted = delete_one(&h.state, &h.pk).await.expect("delete");
    assert_eq!(deleted.data[0].status, DeleteStatus::Deleted);
    assert!(!h.adapter.has_key(&h.pk));
    assert!(h.registry.contains(&h.pk));
    assert!(h.denylist.contains(&h.pk));

    // SEC-1b persistence: with a second entry, `remove` writes a temp file. A
    // directory at that path makes the rewrite fail after admission.
    h.denylist.insert(&[9; 48]).expect("second entry");
    let tmp = h.denylist.path().with_file_name(".rvc.deleted_keys.tmp");
    std::fs::create_dir(tmp).expect("temp path is not a file");

    let again = import_one(&h.state, &h.json, None).await;
    assert_eq!(again.data[0].status, ImportStatus::Error, "persistence failure: {again:?}");
    assert!(h.registry.contains(&h.pk), "failed re-import must not readmit");
    assert!(h.denylist.contains(&h.pk), "failed clear rolls the denylist entry back");
    assert!(h.adapter.has_key(&h.pk), "admission happened before the denylist write failed");
    assert_refused(&h, 6).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_import_after_failed_delete_does_not_readmit() {
    let h = build(Build {
        doppelganger: false,
        drain: Duration::from_millis(200),
        park: true,
        stall_second_export: false,
    });
    let imported = import_one(&h.state, &h.json, None).await;
    assert_eq!(imported.data[0].status, ImportStatus::Imported);

    let park = h.park.as_ref().expect("park").clone();
    let signer = Arc::clone(&h.signer);
    let public = h.public.clone();
    let fork = h.fork.clone();
    let parked =
        tokio::spawn(async move { signer.sign_block(&[0xcd; 32], 42, &public, &fork, &GVR).await });
    tokio::time::timeout(Duration::from_secs(2), park.wait_until_holding())
        .await
        .expect("sign reached the pre-reserve barrier");

    let err = delete_one(&h.state, &h.pk).await.expect_err("drain timeout fails DELETE");
    assert!(err.to_string().contains("signing drain timed out"), "{err}");
    assert!(h.adapter.has_key(&h.pk));
    assert!(h.registry.contains(&h.pk));
    assert_disabled(&h.store, &h.pk);

    let again = import_one(&h.state, &h.json, None).await;
    assert_eq!(again.data[0].status, ImportStatus::Duplicate, "{again:?}");
    assert!(h.adapter.has_key(&h.pk));
    assert!(h.registry.contains(&h.pk), "duplicate import must not readmit");
    assert_disabled(&h.store, &h.pk);

    park.release();
    parked.await.expect("parked sign").expect("in-flight sign already passed the gate");
    assert_refused(&h, 43).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_delete_and_import_never_reopen_a_quiesced_present_key() {
    let h = build(Build {
        doppelganger: false,
        drain: Duration::from_secs(2),
        park: false,
        stall_second_export: false,
    });
    for i in 0..ITERATIONS {
        if !h.adapter.has_key(&h.pk) {
            let imported = import_one(&h.state, &h.json, None).await;
            assert_eq!(
                imported.data[0].status,
                ImportStatus::Imported,
                "iteration {i}: {imported:?}"
            );
        }
        assert!(h.adapter.has_key(&h.pk), "iteration {i}: key missing before the race");
        assert!(!h.registry.contains(&h.pk), "iteration {i}: key still quiesced before the race");

        let slot = 1_000 + i as u64;
        sign(&h, slot).await.unwrap_or_else(|err| panic!("iteration {i}: sign before race: {err}"));
        let slot_pat = format!("\"slot\":\"{slot}\"");

        let (membership_hook, membership_rx, membership_release) = hook_pair();
        h.adapter.set_after_membership_scan_hook(membership_hook);
        let state_d = Arc::clone(&h.state);
        let state_i = Arc::clone(&h.state);
        let json = h.json.clone();
        let pk = h.pk;
        let delete_task = tokio::spawn(async move { delete_one(&state_d, &pk).await });
        wait_entered(membership_rx, "membership_for_delete").await;
        let imported =
            tokio::time::timeout(Duration::from_secs(10), import_one(&state_i, &json, None))
                .await
                .unwrap_or_else(|_| panic!("iteration {i}: import hung"));
        membership_release.send(()).unwrap_or_else(|_| panic!("iteration {i}: release membership"));
        let deleted = tokio::time::timeout(Duration::from_secs(10), delete_task)
            .await
            .unwrap_or_else(|_| panic!("iteration {i}: delete hung"));
        h.adapter.set_after_membership_scan_hook(Arc::new(|| {}));

        let deleted =
            deleted.expect("delete join").unwrap_or_else(|err| panic!("iteration {i}: {err}"));
        assert_eq!(deleted.data[0].status, DeleteStatus::Deleted, "iteration {i}: {deleted:?}");
        assert!(
            deleted.slashing_protection.contains(&slot_pat),
            "iteration {i}: export omitted the signature: {}",
            deleted.slashing_protection
        );
        assert_eq!(
            imported.data[0].status,
            ImportStatus::Duplicate,
            "iteration {i}: import ran while the key was still present: {imported:?}"
        );

        assert!(!h.adapter.has_key(&h.pk), "iteration {i}: delete must remove the key");
        assert!(h.registry.contains(&h.pk), "iteration {i}: delete must leave the key quiesced");
        assert!(
            !h.gate.is_signing_enabled(&h.public),
            "iteration {i}: a quiesced key must not sign"
        );
    }
}

/// Two DELETEs snapshot the same key. The import runs while the second export
/// is in progress, after the first DELETE has already removed the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlapping_deletes_reject_import_during_the_second_export() {
    let h = build(Build {
        doppelganger: false,
        drain: Duration::from_secs(2),
        park: false,
        stall_second_export: true,
    });
    let imported = import_one(&h.state, &h.json, None).await;
    assert_eq!(imported.data[0].status, ImportStatus::Imported);
    let slot = 77u64;
    sign(&h, slot).await.expect("sign before the deletes");
    let slot_pat = format!("\"slot\":\"{slot}\"");

    let arrived = Arc::new(AtomicU32::new(0));
    let arrived_hook = Arc::clone(&arrived);
    h.quiesce.set_after_insert_hook(Arc::new(move || {
        let n = arrived_hook.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            let start = std::time::Instant::now();
            while arrived_hook.load(Ordering::SeqCst) < 2 {
                assert!(start.elapsed() < Duration::from_secs(8), "second DELETE did not quiesce");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }));

    let state_a = Arc::clone(&h.state);
    let state_b = Arc::clone(&h.state);
    let pk = h.pk;
    let delete_a = tokio::spawn(async move { delete_one(&state_a, &pk).await });
    let delete_b = tokio::spawn(async move { delete_one(&state_b, &pk).await });

    let entered = h
        .export_entered
        .as_ref()
        .expect("stall")
        .lock()
        .expect("entered")
        .take()
        .expect("entered once");
    wait_entered(entered, "second export").await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !h.adapter.has_key(&h.pk) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the DELETE that was not stalled did not remove the key");

    let during = import_one(&h.state, &h.json, None).await;
    assert_eq!(during.data[0].status, ImportStatus::Error, "{during:?}");
    assert!(during.data[0].message.contains("delete in progress"), "{during:?}");
    assert!(!h.adapter.has_key(&h.pk), "in-flight DELETE must not admit");
    assert!(h.registry.contains(&h.pk), "readmit must not run");
    assert!(!h.gate.is_signing_enabled(&h.public));
    assert_refused(&h, 78).await;

    h.export_release.as_ref().expect("release").send(()).expect("second export waiting");
    let first = delete_a.await.expect("delete a join").expect("delete a");
    let second = delete_b.await.expect("delete b join").expect("delete b");
    let captured = h
        .export_stall
        .as_ref()
        .expect("stall")
        .captured
        .lock()
        .expect("captured")
        .clone()
        .expect("second export");
    assert!(
        captured.contains(&slot_pat),
        "signature missing from the export that raced the import: {captured}"
    );
    assert!(
        first.slashing_protection.contains(&slot_pat)
            || second.slashing_protection.contains(&slot_pat),
        "neither DELETE exported slot {slot}"
    );

    let again = import_one(&h.state, &h.json, None).await;
    assert_eq!(
        again.data[0].status,
        ImportStatus::Imported,
        "count must drop when both DELETEs return: {again:?}"
    );
    assert!(h.gate.is_signing_enabled(&h.public));
}

/// When the DELETE drops `tracked_keys`, its teardown has already moved the
/// forward window to `Unmonitored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_cancels_doppelganger_before_unlocking_tracked_keys() {
    let h = build(Build {
        doppelganger: true,
        drain: Duration::from_secs(2),
        park: false,
        stall_second_export: false,
    });
    let imported = import_one(&h.state, &h.json, None).await;
    assert_eq!(imported.data[0].status, ImportStatus::Imported);
    let machine = h.machine.as_ref().expect("doppelganger on");
    satisfy_window(machine, h.clock.as_ref().expect("clock"), &h.public);
    assert_eq!(machine.status(&h.public), ForwardWindowStatus::Safe);

    let (hook, entered, release) = hook_pair();
    h.adapter.set_after_delete_unlock_hook(hook);
    let state = Arc::clone(&h.state);
    let pk = h.pk;
    let delete_task = tokio::spawn(async move { delete_one(&state, &pk).await });
    wait_entered(entered, "after delete unlock").await;

    assert_eq!(
        machine.status(&h.public),
        ForwardWindowStatus::Unmonitored,
        "cancel must run before tracked_keys is released"
    );
    let during = import_one(&h.state, &h.json, None).await;
    assert_eq!(during.data[0].status, ImportStatus::Error, "{during:?}");
    assert!(!h.adapter.has_key(&h.pk));
    assert!(!h.gate.is_signing_enabled(&h.public), "import must not open signing");
    assert_refused(&h, 90).await;

    release.send(()).expect("release delete hook");
    let deleted = delete_task.await.expect("delete join").expect("delete");
    assert_eq!(deleted.data[0].status, DeleteStatus::Deleted, "{deleted:?}");
}

// --- Keystore DELETE waits for tracked_keys off the async worker (#1225) ---

/// The thread that holds `tracked_keys` and the sender that releases it.
type Holder = (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<bool>);

/// Holds `keys` on a new thread until the test releases it. The thread
/// returns whether the release came within 5 s.
fn hold_tracked_keys(keys: Arc<crate::quiesce::TrackedKeys>) -> Holder {
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let thread = std::thread::spawn(move || {
        let _keys = keys.lock();
        held_tx.send(()).expect("the test holds the receiver");
        release_rx.recv_timeout(Duration::from_secs(5)).is_ok()
    });
    held_rx.recv_timeout(Duration::from_secs(5)).expect("the holder took tracked_keys");
    (release_tx, thread)
}

/// On a one-worker runtime, a DELETE waits for the real `tracked_keys`, which
/// `arm` makes a thread take at one point of the DELETE. The test task still
/// runs and releases the lock.
async fn assert_delete_waits_for_tracked_keys_off_the_worker(
    arm: impl FnOnce(&Harness, Arc<dyn Fn() + Send + Sync>),
) {
    let h = build(Build {
        doppelganger: true,
        drain: Duration::from_secs(2),
        park: false,
        stall_second_export: false,
    });
    let imported = import_one(&h.state, &h.json, None).await;
    assert_eq!(imported.data[0].status, ImportStatus::Imported);

    let keys = Arc::clone(&h.adapter.tracked_keys);
    let held: Arc<Mutex<Option<Holder>>> = Arc::new(Mutex::new(None));
    let hook_keys = Arc::clone(&keys);
    let hook_held = Arc::clone(&held);
    let hold: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        let mut slot = hook_held.lock().expect("holder slot");
        if slot.is_none() {
            *slot = Some(hold_tracked_keys(Arc::clone(&hook_keys)));
        }
    });
    let before = keys.contended();
    arm(&h, hold);
    let state = Arc::clone(&h.state);
    let pk = h.pk;
    let delete = tokio::spawn(async move { delete_one(&state, &pk).await });
    wait_contended(keys, before).await;

    let (release, holder) = held.lock().expect("holder slot").take().expect("tracked_keys held");
    let _ = release.send(());
    let released = holder.join().expect("holder thread");
    assert!(released, "the DELETE waited for tracked_keys on the only async worker");
    let deleted = delete.await.expect("delete join").expect("delete");
    assert_eq!(deleted.data[0].status, DeleteStatus::Deleted, "{deleted:?}");
    assert!(!h.adapter.has_key(&h.pk));
}

/// Held before the DELETE starts: the membership snapshot waits.
#[tokio::test(flavor = "current_thread")]
async fn keystore_delete_membership_waits_for_tracked_keys_off_the_worker() {
    assert_delete_waits_for_tracked_keys_off_the_worker(|_, hold| hold()).await;
}

/// Held after the membership snapshot: the quiesce gate close waits.
#[tokio::test(flavor = "current_thread")]
async fn keystore_delete_quiesce_gate_waits_for_tracked_keys_off_the_worker() {
    assert_delete_waits_for_tracked_keys_off_the_worker(|h, hold| {
        h.adapter.set_after_membership_scan_hook(hold);
    })
    .await;
}

/// Held after the quiesce gate close: the keystore removal waits.
#[tokio::test(flavor = "current_thread")]
async fn keystore_delete_removal_waits_for_tracked_keys_off_the_worker() {
    assert_delete_waits_for_tracked_keys_off_the_worker(|h, hold| {
        h.quiesce.set_after_insert_hook(hold);
    })
    .await;
}

// --- A DELETE holds no state_lock while it waits for tracked_keys or unlinks (#1187) ---

/// Two `state_lock` users on a tokio worker, for a key that is not loaded:
/// `on_import`, as the import handler calls it, and
/// `cancel_enable_on_disable`, the store disable listener that the slashing
/// monitor's disable runs. Sends on `done` when both returned.
fn spawn_state_lock_users(
    runtime: &tokio::runtime::Handle,
    life: Arc<DoppelgangerLifecycle>,
    done: std::sync::mpsc::Sender<()>,
) -> tokio::task::JoinHandle<()> {
    runtime.spawn(async move {
        let other = SecretKey::generate().public_key().to_bytes();
        life.on_import(other, keymanager_api::ImportKind::Remote).expect("on_import");
        life.cancel_enable_on_disable(&other);
        let _ = done.send(());
    })
}

/// Holds `keys` on a new thread until `done` gets a message, at most 5 s. The
/// thread returns whether `done` got the message first.
fn hold_tracked_keys_until(
    keys: Arc<crate::quiesce::TrackedKeys>,
    done: std::sync::mpsc::Receiver<()>,
) -> std::thread::JoinHandle<bool> {
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        let _keys = keys.lock();
        held_tx.send(()).expect("the test holds the receiver");
        done.recv_timeout(Duration::from_secs(5)).is_ok()
    });
    held_rx.recv_timeout(Duration::from_secs(5)).expect("the holder took tracked_keys");
    thread
}

/// An import holds `tracked_keys` across its file writes and fsyncs. A
/// keystore DELETE that waits for `tracked_keys` must not hold `state_lock`,
/// so `state_lock` users on the only worker finish while the lock is held.
#[tokio::test(flavor = "current_thread")]
async fn state_lock_users_do_not_wait_for_a_delete_that_waits_for_tracked_keys() {
    let h = build(Build {
        doppelganger: true,
        drain: Duration::from_secs(2),
        park: false,
        stall_second_export: false,
    });
    let imported = import_one(&h.state, &h.json, None).await;
    assert_eq!(imported.data[0].status, ImportStatus::Imported);

    let keys = Arc::clone(&h.adapter.tracked_keys);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let holder = Arc::new(Mutex::new(None));
    let done_rx = Mutex::new(Some(done_rx));
    h.quiesce.set_after_insert_hook(Arc::new({
        let (keys, holder) = (Arc::clone(&keys), Arc::clone(&holder));
        move || {
            if let Some(done) = done_rx.lock().expect("done slot").take() {
                *holder.lock().expect("holder slot") =
                    Some(hold_tracked_keys_until(Arc::clone(&keys), done));
            }
        }
    }));
    let before = keys.contended();
    let state = Arc::clone(&h.state);
    let pk = h.pk;
    let delete = tokio::spawn(async move { delete_one(&state, &pk).await });
    wait_contended(Arc::clone(&keys), before).await;

    let runtime = tokio::runtime::Handle::current();
    spawn_state_lock_users(&runtime, Arc::clone(&h.state.doppelganger), done_tx)
        .await
        .expect("state_lock users");

    let holder = holder.lock().expect("holder slot").take().expect("tracked_keys held");
    let done_first = tokio::task::spawn_blocking(move || holder.join().expect("holder thread"))
        .await
        .expect("holder join");
    assert!(done_first, "a state_lock user waited for a DELETE that waits for tracked_keys");
    let deleted = delete.await.expect("delete join").expect("delete");
    assert_eq!(deleted.data[0].status, DeleteStatus::Deleted, "{deleted:?}");
    assert!(!h.adapter.has_key(&h.pk));
}

/// The keystore unlink and the directory fsyncs of a DELETE run under
/// `tracked_keys` only: `state_lock` users on the worker finish meanwhile.
#[tokio::test(flavor = "current_thread")]
async fn state_lock_users_do_not_wait_for_the_keystore_unlink_of_a_delete() {
    let h = build(Build {
        doppelganger: true,
        drain: Duration::from_secs(2),
        park: false,
        stall_second_export: false,
    });
    let imported = import_one(&h.state, &h.json, None).await;
    assert_eq!(imported.data[0].status, ImportStatus::Imported);

    let done_first = Arc::new(Mutex::new(None));
    let runtime = tokio::runtime::Handle::current();
    h.adapter.set_before_delete_files_hook(Arc::new({
        let (life, done_first) = (Arc::clone(&h.state.doppelganger), Arc::clone(&done_first));
        move || {
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            spawn_state_lock_users(&runtime, Arc::clone(&life), done_tx);
            let done = done_rx.recv_timeout(Duration::from_secs(5)).is_ok();
            done_first.lock().expect("done slot").get_or_insert(done);
        }
    }));

    let deleted = delete_one(&h.state, &h.pk).await.expect("delete");

    assert_eq!(deleted.data[0].status, DeleteStatus::Deleted, "{deleted:?}");
    assert_eq!(
        *done_first.lock().expect("done slot"),
        Some(true),
        "a state_lock user waited for the keystore unlink of a DELETE"
    );
}

/// The teardown of a keystore DELETE (`finish_delete`) runs before the adapter
/// releases `tracked_keys`. An import of the key that starts in the teardown
/// waits for it, so it cannot land between the removal and the teardown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_import_that_starts_in_the_delete_teardown_waits_for_it() {
    use std::sync::atomic::AtomicBool;

    let h = build(Build {
        doppelganger: true,
        drain: Duration::from_secs(2),
        park: false,
        stall_second_export: false,
    });
    let imported = import_one(&h.state, &h.json, None).await;
    assert_eq!(imported.data[0].status, ImportStatus::Imported);

    let returned_in_teardown = Arc::new(Mutex::new(None));
    let import = Arc::new(Mutex::new(None));
    h.window_monitor.as_ref().expect("doppelganger on").pause_once_before_cancel({
        let keys = Arc::clone(&h.adapter.tracked_keys);
        let (adapter, json) = (Arc::clone(&h.adapter), h.json.clone());
        let (returned_in_teardown, import) =
            (Arc::clone(&returned_in_teardown), Arc::clone(&import));
        move || {
            let before = keys.contended();
            let returned = Arc::new(AtomicBool::new(false));
            let thread = std::thread::spawn({
                let returned = Arc::clone(&returned);
                move || {
                    let result = super::block_on(adapter.import_keystore(&json, PASSWORD));
                    returned.store(true, Ordering::SeqCst);
                    result
                }
            });
            super::wait_until_blocked_or_returned(&keys, before, &returned);
            *returned_in_teardown.lock().expect("slot") = Some(returned.load(Ordering::SeqCst));
            *import.lock().expect("slot") = Some(thread);
        }
    });

    let deleted = delete_one(&h.state, &h.pk).await.expect("delete");
    let thread = import.lock().expect("slot").take().expect("the teardown ran its cancel");
    // `DeleteInProgress` or `Ok`, by when it gets `tracked_keys` after the DELETE.
    let _ = tokio::task::spawn_blocking(move || thread.join().expect("import thread"))
        .await
        .expect("import join");

    assert_eq!(deleted.data[0].status, DeleteStatus::Deleted, "{deleted:?}");
    assert_eq!(
        *returned_in_teardown.lock().expect("slot"),
        Some(false),
        "an import ran inside the DELETE teardown"
    );
}

/// Forwards to the keystore adapter. At the start of each
/// `end_delete_export`, sends whether the quiesce registry holds `pk`.
struct EndObserver {
    inner: Arc<KeystoreManagerAdapter>,
    registry: Arc<QuiesceRegistry>,
    pk: Pubkey,
    seen: Mutex<std::sync::mpsc::Sender<bool>>,
}

#[async_trait]
impl KeystoreManager for EndObserver {
    fn list_keys(&self) -> Vec<Pubkey> {
        self.inner.list_keys()
    }

    fn has_key(&self, pubkey: &Pubkey) -> bool {
        self.inner.has_key(pubkey)
    }

    async fn import_keystore(
        &self,
        keystore_json: &str,
        password: &str,
    ) -> Result<Pubkey, keymanager_api::traits::ImportKeystoreError> {
        self.inner.import_keystore(keystore_json, password).await
    }

    fn delete_keystore(
        &self,
        pubkey: &Pubkey,
    ) -> Result<bool, keymanager_api::traits::DeleteKeystoreError> {
        self.inner.delete_keystore(pubkey)
    }

    fn delete_exported_keystore(
        &self,
        pubkey: &Pubkey,
        members: &[Pubkey],
    ) -> Result<bool, keymanager_api::traits::DeleteKeystoreError> {
        self.inner.delete_exported_keystore(pubkey, members)
    }

    fn delete_exported_keystore_then(
        &self,
        pubkey: &Pubkey,
        members: &[Pubkey],
        teardown: &mut dyn FnMut(&Result<bool, keymanager_api::traits::DeleteKeystoreError>),
    ) -> Result<bool, keymanager_api::traits::DeleteKeystoreError> {
        self.inner.delete_exported_keystore_then(pubkey, members, teardown)
    }

    fn membership_for_delete(&self, candidates: &[Pubkey]) -> Vec<Pubkey> {
        self.inner.membership_for_delete(candidates)
    }

    fn begin_delete_export(&self, members: &[Pubkey]) {
        self.inner.begin_delete_export(members);
    }

    fn end_delete_export(&self, members: &[Pubkey]) {
        let _ = self.seen.lock().expect("seen").send(self.registry.contains(&self.pk));
        self.inner.end_delete_export(members);
    }
}

/// A client disconnect drops the DELETE while its signing-gate close waits
/// for `tracked_keys`. The in-flight count must not end before that close:
/// else a later DELETE and re-import of the key can finish first, and the late
/// close then quiesces the re-imported key until a restart.
#[tokio::test(flavor = "current_thread")]
async fn a_dropped_delete_ends_its_count_only_after_its_gate_close() {
    let h = build(Build {
        doppelganger: false,
        drain: Duration::from_secs(2),
        park: false,
        stall_second_export: false,
    });
    let imported = import_one(&h.state, &h.json, None).await;
    assert_eq!(imported.data[0].status, ImportStatus::Imported);
    assert!(!h.registry.contains(&h.pk));

    let (seen_tx, seen_rx) = std::sync::mpsc::channel();
    let observer = Arc::new(EndObserver {
        inner: Arc::clone(&h.adapter),
        registry: Arc::clone(&h.registry),
        pk: h.pk,
        seen: Mutex::new(seen_tx),
    });
    let state = Arc::new(AppState {
        keystore_manager: observer,
        slashing_protection: Arc::clone(&h.state.slashing_protection),
        doppelganger: Arc::clone(&h.state.doppelganger),
        validator_manager: Arc::clone(&h.state.validator_manager),
        remote_key_manager: Arc::clone(&h.state.remote_key_manager),
        config_manager: Arc::clone(&h.state.config_manager),
        exit_manager: None,
        allow_insecure_remote_signer: false,
        attesting_enabled: Arc::clone(&h.state.attesting_enabled),
        attesting_enabled_gauge: crate::metrics::RvcMetrics::for_test().attesting_enabled,
        last_set_attesting_enabled: Mutex::new(None),
        import_keystores_rate: Mutex::new(std::collections::HashMap::new()),
        remote_key_limits: Default::default(),
    });

    // Held after the membership scan: the gate close is the next wait.
    let keys = Arc::clone(&h.adapter.tracked_keys);
    let held: Arc<Mutex<Option<Holder>>> = Arc::new(Mutex::new(None));
    let hook_keys = Arc::clone(&keys);
    let hook_held = Arc::clone(&held);
    h.adapter.set_after_membership_scan_hook(Arc::new(move || {
        *hook_held.lock().expect("holder slot") = Some(hold_tracked_keys(Arc::clone(&hook_keys)));
    }));
    let before = keys.contended();
    let pk = h.pk;
    let delete = tokio::spawn(async move { delete_one(&state, &pk).await });
    wait_contended(keys, before).await;
    assert!(!h.registry.contains(&h.pk), "the gate closed while tracked_keys was held");

    delete.abort();
    assert!(delete.await.expect_err("the handler was aborted").is_cancelled());
    let (release, holder) = held.lock().expect("holder slot").take().expect("tracked_keys held");
    release.send(()).expect("the holder waits");
    assert!(holder.join().expect("holder thread"));

    let closed_before_end = tokio::task::spawn_blocking(move || {
        seen_rx.recv_timeout(Duration::from_secs(5)).expect("end_delete_export ran")
    })
    .await
    .expect("end wait");
    assert!(closed_before_end, "the in-flight count ended before the signing-gate close");
    assert!(h.registry.contains(&h.pk));
    assert!(h.adapter.has_key(&h.pk), "the aborted DELETE removed the keystore");
}

// --- The end of a DELETE count does not wait for tracked_keys (#1259) ---

/// The end of a count runs on the thread that drops its last handle: an async
/// worker, or the thread that shuts the runtime down. It must not wait for
/// `tracked_keys`, which an import holds across its file writes. It ends the
/// count of one membership snapshot, not all of them.
#[test]
fn end_delete_export_does_not_wait_for_tracked_keys() {
    use std::sync::atomic::AtomicBool;

    let h = build(Build {
        doppelganger: false,
        drain: Duration::from_secs(2),
        park: false,
        stall_second_export: false,
    });
    let imported = super::block_on(import_one(&h.state, &h.json, None));
    assert_eq!(imported.data[0].status, ImportStatus::Imported);
    let first = h.adapter.membership_for_delete(&[h.pk]);
    let second = h.adapter.membership_for_delete(&[h.pk]);
    assert_eq!((first.as_slice(), second.as_slice()), ([h.pk].as_slice(), [h.pk].as_slice()));

    let keys = Arc::clone(&h.adapter.tracked_keys);
    let key_set = keys.lock();
    let before = keys.contended();
    let returned = Arc::new(AtomicBool::new(false));
    let end = std::thread::spawn({
        let adapter = Arc::clone(&h.adapter);
        let returned = Arc::clone(&returned);
        move || {
            adapter.end_delete_export(&first);
            returned.store(true, Ordering::SeqCst);
        }
    });
    super::wait_until_blocked_or_returned(&keys, before, &returned);
    let returned_under_lock = returned.load(Ordering::SeqCst);
    drop(key_set);
    end.join().expect("end thread");

    assert!(returned_under_lock, "end_delete_export waited for tracked_keys");
    assert_eq!(h.adapter.delete_inflight_count(&h.pk), 1, "one end must end one count");
    h.adapter.end_delete_export(&second);
    assert_eq!(h.adapter.delete_inflight_count(&h.pk), 0);
}

// --- Shutdown drops a live DELETE without waiting for tracked_keys (#1259) ---

/// The shutdown grace of these tests. A shutdown that waits for
/// `tracked_keys` takes as long as the holder keeps it (5 s).
const SHUTDOWN_GRACE: Duration = Duration::from_millis(300);

/// How much longer than its grace a shutdown can take on a loaded host.
const SHUTDOWN_MARGIN: Duration = Duration::from_millis(1500);

/// Where the live DELETE waits when the runtime shuts down.
#[derive(Clone, Copy, Debug)]
enum Suspended {
    /// In `export_interchange`.
    Export,
    /// In `drain_for_delete`.
    Drain,
    /// In the wait for a call permit before the keystore removal.
    RemovalPermit,
}

/// Each export waits until the test adds a permit to `open`.
///
/// When an export returns, it records the number of parked polls of the live
/// DELETE (see [`ParkedPolls`]) in `returned_at`.
struct HeldExport {
    inner: Arc<dyn SlashingProtection>,
    started: tokio::sync::Semaphore,
    open: tokio::sync::Semaphore,
    parked: Arc<ParkedPolls>,
    returned_at: Mutex<Option<u64>>,
}

#[async_trait]
impl SlashingProtection for HeldExport {
    async fn import_interchange(&self, json: &str) -> Result<(), SlashingProtectionError> {
        self.inner.import_interchange(json).await
    }

    async fn export_interchange(
        &self,
        pubkeys: &[Pubkey],
    ) -> Result<ExportedInterchange, SlashingProtectionError> {
        self.started.add_permits(1);
        self.open.acquire().await.expect("the export gate stays open").forget();
        let exported = self.inner.export_interchange(pubkeys).await;
        *self.returned_at.lock().expect("returned_at") = Some(self.parked.count());
        exported
    }
}

/// Counts the polls of a task that end `Pending`: each one parks the task at
/// an await.
#[derive(Default)]
struct ParkedPolls {
    count: std::sync::atomic::AtomicU64,
    changed: Notify,
}

impl ParkedPolls {
    fn count(&self) -> u64 {
        self.count.load(Ordering::SeqCst)
    }

    /// Waits until more than `after` polls parked the task, at most 5 s.
    async fn wait_for_more_than(&self, after: u64) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if self.count() > after {
                    return;
                }
                changed.await;
            }
        })
        .await
        .expect("the live DELETE did not park after its export");
    }
}

/// Polls `inner` and counts each poll that ends `Pending` in `parked`.
struct ParkProbe<F> {
    inner: std::pin::Pin<Box<F>>,
    parked: Arc<ParkedPolls>,
}

impl<F: std::future::Future> std::future::Future for ParkProbe<F> {
    type Output = F::Output;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<F::Output> {
        let polled = self.inner.as_mut().poll(cx);
        if polled.is_pending() {
            self.parked.count.fetch_add(1, Ordering::SeqCst);
            self.parked.changed.notify_waiters();
        }
        polled
    }
}

/// The VC adapter. With `endless`, its drain never ends.
struct EndlessDrain {
    inner: Arc<SigningQuiesceAdapter>,
    endless: bool,
    started: tokio::sync::Semaphore,
}

#[async_trait]
impl SigningQuiesce for EndlessDrain {
    async fn quiesce(&self, pubkey: &Pubkey, timeout: Duration) -> Result<(), QuiesceError> {
        self.inner.quiesce(pubkey, timeout).await
    }

    fn close(&self, pubkey: &Pubkey) {
        self.inner.close(pubkey);
    }

    async fn drain(&self, pubkey: &Pubkey, timeout: Duration) -> Result<(), QuiesceError> {
        if !self.endless {
            return self.inner.drain(pubkey, timeout).await;
        }
        self.started.add_permits(1);
        std::future::pending().await
    }
}

/// A live DELETE that holds an in-flight count, while an import holds
/// `tracked_keys` and two DELETEs hold both call permits.
struct LiveDelete {
    h: Harness,
    holder: Holder,
}

impl LiveDelete {
    /// The in-flight count of the live DELETE.
    fn count(&self) -> u32 {
        self.h.adapter.delete_inflight_count(&self.h.pk)
    }

    /// Releases `tracked_keys`. Returns whether the holder kept it until now.
    fn release(self) -> bool {
        let (release, holder) = self.holder;
        let _ = release.send(());
        holder.join().expect("holder thread")
    }
}

async fn suspend_a_live_delete(suspended: Suspended) -> LiveDelete {
    let h = build(Build {
        doppelganger: false,
        drain: Duration::from_secs(30),
        park: false,
        stall_second_export: false,
    });
    let imported = import_one(&h.state, &h.json, None).await;
    assert_eq!(imported.data[0].status, ImportStatus::Imported);

    let parked = Arc::new(ParkedPolls::default());
    let export = Arc::new(HeldExport {
        inner: Arc::clone(&h.state.slashing_protection),
        started: tokio::sync::Semaphore::new(0),
        open: tokio::sync::Semaphore::new(0),
        parked: Arc::clone(&parked),
        returned_at: Mutex::new(None),
    });
    let drain = Arc::new(EndlessDrain {
        inner: Arc::clone(&h.quiesce),
        endless: matches!(suspended, Suspended::Drain),
        started: tokio::sync::Semaphore::new(0),
    });
    let lifecycle = DoppelgangerLifecycle::new(
        Duration::ZERO,
        Arc::clone(h.state.doppelganger.monitor()),
        Arc::clone(&h.state.validator_manager),
    )
    .with_signing_quiesce(Arc::clone(&drain) as _, Duration::from_secs(30));
    let state = Arc::new(AppState {
        keystore_manager: Arc::clone(&h.state.keystore_manager),
        slashing_protection: Arc::clone(&export) as _,
        doppelganger: Arc::new(lifecycle),
        validator_manager: Arc::clone(&h.state.validator_manager),
        remote_key_manager: Arc::clone(&h.state.remote_key_manager),
        config_manager: Arc::clone(&h.state.config_manager),
        exit_manager: None,
        allow_insecure_remote_signer: false,
        attesting_enabled: Arc::clone(&h.state.attesting_enabled),
        attesting_enabled_gauge: crate::metrics::RvcMetrics::for_test().attesting_enabled,
        last_set_attesting_enabled: Mutex::new(None),
        import_keystores_rate: Mutex::new(std::collections::HashMap::new()),
        remote_key_limits: Default::default(),
    });

    let pk = h.pk;
    tokio::spawn(ParkProbe {
        inner: Box::pin({
            let state = Arc::clone(&state);
            async move { delete_one(&state, &pk).await }
        }),
        parked: Arc::clone(&parked),
    });
    let started = match suspended {
        Suspended::Drain => &drain.started,
        Suspended::Export | Suspended::RemovalPermit => &export.started,
    };
    tokio::time::timeout(Duration::from_secs(5), started.acquire())
        .await
        .expect("the live DELETE was not suspended")
        .expect("the semaphore stays open")
        .forget();

    let keys = Arc::clone(&h.adapter.tracked_keys);
    let before = keys.contended();
    let holder = hold_tracked_keys(Arc::clone(&keys));
    for id in [0xa1u8, 0xa2] {
        let state = Arc::clone(&state);
        tokio::spawn(async move { delete_one(&state, &[id; 48]).await });
    }
    wait_contended(Arc::clone(&keys), before + 1).await;
    if let Suspended::RemovalPermit = suspended {
        // The two DELETEs hold both permits. After its export, the live
        // DELETE runs no await before the permit of its removal, so its
        // first park after the export is in that permit wait.
        let contended = keys.contended();
        export.open.add_permits(1);
        let returned_at = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let changed = parked.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if let Some(at) = *export.returned_at.lock().expect("returned_at") {
                    return at;
                }
                changed.await;
            }
        })
        .await
        .expect("the export of the live DELETE did not return");
        parked.wait_for_more_than(returned_at).await;
        assert_eq!(keys.contended(), contended, "the live DELETE did not wait for a permit");
    }
    let live = LiveDelete { h, holder };
    assert_eq!(live.count(), 1, "the live DELETE holds no count");
    live
}

/// The runtime flavors of the shutdown tests. `main` uses `MultiThread`:
/// its workers drop the live tasks. A current-thread runtime drops them on
/// the thread that shuts it down.
#[derive(Clone, Copy, Debug)]
enum Flavor {
    MultiThread,
    CurrentThread,
}

fn runtime(flavor: Flavor) -> tokio::runtime::Runtime {
    match flavor {
        Flavor::MultiThread => {
            tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()
        }
        Flavor::CurrentThread => tokio::runtime::Builder::new_current_thread().enable_all().build(),
    }
    .expect("runtime")
}

/// Runs `shut_down` on a watchdog thread. Returns how long it took, or `None`
/// when it did not return in its grace plus the margin and 2 s more.
fn time_on_watchdog(shut_down: impl FnOnce() + Send + 'static) -> Option<Duration> {
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let start = Instant::now();
        shut_down();
        let _ = done_tx.send(start.elapsed());
    });
    done_rx.recv_timeout(SHUTDOWN_GRACE + SHUTDOWN_MARGIN + Duration::from_secs(2)).ok()
}

/// The shutdown returned in its grace plus the margin, and the count of the
/// live DELETE ended before it returned: no thread waits for `tracked_keys`
/// to end it.
fn assert_shut_down_in_time(live: LiveDelete, elapsed: Option<Duration>, what: String) {
    let count = live.count();
    assert!(live.release(), "the import released tracked_keys before the test");
    assert!(
        elapsed.is_some_and(|elapsed| elapsed < SHUTDOWN_GRACE + SHUTDOWN_MARGIN),
        "the shutdown with a live DELETE {what} took {elapsed:?}: it waited for tracked_keys"
    );
    assert_eq!(count, 0, "the count of the live DELETE {what} did not end at the shutdown");
}

/// `Runtime::shutdown_timeout` drops a live DELETE handler task. The end of
/// its count does not wait for the `tracked_keys` that an import holds.
fn assert_shutdown_drops_a_live_delete_in_time(flavor: Flavor, suspended: Suspended) {
    let runtime = runtime(flavor);
    let live = runtime.block_on(suspend_a_live_delete(suspended));

    let elapsed = time_on_watchdog(move || runtime.shutdown_timeout(SHUTDOWN_GRACE));

    assert_shut_down_in_time(live, elapsed, format!("in {suspended:?} on {flavor:?}"));
}

#[test]
fn shutdown_drops_a_delete_suspended_in_its_export_in_time() {
    assert_shutdown_drops_a_live_delete_in_time(Flavor::MultiThread, Suspended::Export);
    assert_shutdown_drops_a_live_delete_in_time(Flavor::CurrentThread, Suspended::Export);
}

#[test]
fn shutdown_drops_a_delete_suspended_in_its_drain_in_time() {
    assert_shutdown_drops_a_live_delete_in_time(Flavor::MultiThread, Suspended::Drain);
    assert_shutdown_drops_a_live_delete_in_time(Flavor::CurrentThread, Suspended::Drain);
}

#[test]
fn shutdown_drops_a_delete_waiting_for_a_removal_permit_in_time() {
    assert_shutdown_drops_a_live_delete_in_time(Flavor::MultiThread, Suspended::RemovalPermit);
    assert_shutdown_drops_a_live_delete_in_time(Flavor::CurrentThread, Suspended::RemovalPermit);
}

/// `block_on_then_shutdown_within` on the runtime of `main` returns in its
/// grace while a live DELETE waits in its export and an import holds
/// `tracked_keys`. The setup runs before the timed shutdown.
#[test]
fn block_on_then_shutdown_returns_in_time_with_a_live_delete() {
    let runtime = runtime(Flavor::MultiThread);
    let live = runtime.block_on(suspend_a_live_delete(Suspended::Export));

    let elapsed = time_on_watchdog(move || {
        crate::startup::block_on_then_shutdown_within(runtime, async {}, SHUTDOWN_GRACE);
    });

    assert_shut_down_in_time(live, elapsed, "in its export".into());
}
