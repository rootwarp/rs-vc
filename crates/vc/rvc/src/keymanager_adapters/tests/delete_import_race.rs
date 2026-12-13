//! Races between a DELETE and an import, with the production adapters behind the
//! real router.
//!
//! #1090: a DELETE between the end of an import and `on_import`. [`Paused`] holds
//! the import after its adapter call returned, so `tracked_keys` is free, and
//! before the handler calls `on_import`.
//!
//! #1157, #911: an import between the checks of a keystore DELETE and the delete.
//! [`ImportAfterCheck`] runs the import.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, OnceLock};
use std::time::Duration;

use doppelganger::ForwardWindowStatus;
use http_body_util::BodyExt;
use keymanager_api::lifecycle::ImportKind;
use keymanager_api::traits::{DeleteKeystoreError, DeleteRemoteKeyError};
use serde_json::{json, Value};
use tower::ServiceExt;

use super::*;

const HANG_GUARD: Duration = Duration::from_secs(20);

struct Paused<T> {
    inner: T,
    imported: mpsc::SyncSender<()>,
    resume: parking_lot::Mutex<mpsc::Receiver<()>>,
}

impl<T> Paused<T> {
    fn new(inner: T) -> (Arc<Self>, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (imported, imported_rx) = mpsc::sync_channel(1);
        let (resume_tx, resume) = mpsc::channel();
        let paused = Self { inner, imported, resume: parking_lot::Mutex::new(resume) };
        (Arc::new(paused), imported_rx, resume_tx)
    }

    fn pause(&self) {
        self.imported.send(()).expect("the test waits for the import");
        self.resume.lock().recv_timeout(HANG_GUARD).expect("the test resumes the import");
    }
}

#[async_trait::async_trait]
impl KeystoreManager for Paused<KeystoreManagerAdapter> {
    fn list_keys(&self) -> Vec<Pubkey> {
        self.inner.list_keys()
    }

    fn has_key(&self, pubkey: &Pubkey) -> bool {
        self.inner.has_key(pubkey)
    }

    async fn import_keystore(
        &self,
        json: &str,
        password: &str,
    ) -> Result<Pubkey, ImportKeystoreError> {
        let imported = self.inner.import_keystore(json, password).await;
        self.pause();
        imported
    }

    fn delete_keystore(&self, pubkey: &Pubkey) -> Result<bool, DeleteKeystoreError> {
        self.inner.delete_keystore(pubkey)
    }

    fn delete_exported_keystore(
        &self,
        pubkey: &Pubkey,
        members: &[Pubkey],
    ) -> Result<bool, DeleteKeystoreError> {
        self.inner.delete_exported_keystore(pubkey, members)
    }

    fn delete_exported_keystore_then(
        &self,
        pubkey: &Pubkey,
        members: &[Pubkey],
        teardown: &mut dyn FnMut(&Result<bool, DeleteKeystoreError>),
    ) -> Result<bool, DeleteKeystoreError> {
        self.inner.delete_exported_keystore_then(pubkey, members, teardown)
    }

    fn membership_for_delete(&self, candidates: &[Pubkey]) -> Vec<Pubkey> {
        self.inner.membership_for_delete(candidates)
    }

    fn begin_delete_export(&self, members: &[Pubkey]) {
        self.inner.begin_delete_export(members);
    }

    fn end_delete_export(&self, members: &[Pubkey]) {
        self.inner.end_delete_export(members);
    }
}

impl RemoteKeyManager for Paused<Arc<RemoteKeyManagerAdapter>> {
    fn list_remote_keys(&self) -> Vec<(Pubkey, String)> {
        self.inner.list_remote_keys()
    }

    fn has_remote_key(&self, pubkey: &Pubkey) -> bool {
        self.inner.has_remote_key(pubkey)
    }

    fn import_remote_key(&self, pubkey: Pubkey, url: String) -> Result<(), ImportRemoteKeyError> {
        let imported = self.inner.import_remote_key(pubkey, url);
        self.pause();
        imported
    }

    fn delete_remote_key(&self, pubkey: &Pubkey) -> Result<bool, DeleteRemoteKeyError> {
        self.inner.delete_remote_key(pubkey)
    }

    fn delete_remote_key_then(
        &self,
        pubkey: &Pubkey,
        teardown: &mut dyn FnMut(&Result<bool, DeleteRemoteKeyError>),
    ) -> Result<bool, DeleteRemoteKeyError> {
        self.inner.delete_remote_key_then(pubkey, teardown)
    }
}

/// Runs `import` directly after the second `has_remote_key` answer. The first
/// answer selects the keys to export, and the second one is the check before the
/// delete.
struct ImportAfterCheck {
    inner: Arc<RemoteKeyManagerAdapter>,
    answers: AtomicUsize,
    import: OnceLock<Box<dyn Fn() + Send + Sync>>,
}

impl ImportAfterCheck {
    fn new(inner: &Arc<RemoteKeyManagerAdapter>) -> Arc<Self> {
        let (answers, import) = (AtomicUsize::new(0), OnceLock::new());
        Arc::new(Self { inner: Arc::clone(inner), answers, import })
    }
}

impl RemoteKeyManager for ImportAfterCheck {
    fn list_remote_keys(&self) -> Vec<(Pubkey, String)> {
        self.inner.list_remote_keys()
    }

    fn has_remote_key(&self, pubkey: &Pubkey) -> bool {
        let answer = self.inner.has_remote_key(pubkey);
        if self.answers.fetch_add(1, Ordering::SeqCst) == 1 {
            assert!(!answer, "the key is not a remote key at the check");
            self.import.get().expect("the test sets the import")();
        }
        answer
    }

    fn import_remote_key(&self, pubkey: Pubkey, url: String) -> Result<(), ImportRemoteKeyError> {
        self.inner.import_remote_key(pubkey, url)
    }

    fn delete_remote_key(&self, pubkey: &Pubkey) -> Result<bool, DeleteRemoteKeyError> {
        self.inner.delete_remote_key(pubkey)
    }

    fn delete_remote_key_then(
        &self,
        pubkey: &Pubkey,
        teardown: &mut dyn FnMut(&Result<bool, DeleteRemoteKeyError>),
    ) -> Result<bool, DeleteRemoteKeyError> {
        self.inner.delete_remote_key_then(pubkey, teardown)
    }
}

fn server(
    store: &Arc<ValidatorStore>,
    machine: &Arc<ForwardWindowMachine>,
    keystore_manager: Arc<dyn KeystoreManager>,
    remote_key_manager: Arc<dyn RemoteKeyManager>,
) -> keymanager_api::KeymanagerServer {
    let monitor = Arc::new(ForwardWindowMonitor::new(Arc::clone(machine), Arc::new(|| 5)));
    server_with_monitor(store, monitor, keystore_manager, remote_key_manager)
}

fn server_with_monitor(
    store: &Arc<ValidatorStore>,
    monitor: Arc<ForwardWindowMonitor>,
    keystore_manager: Arc<dyn KeystoreManager>,
    remote_key_manager: Arc<dyn RemoteKeyManager>,
) -> keymanager_api::KeymanagerServer {
    keymanager_api::KeymanagerServer::new(
        keymanager_api::KeymanagerDeps {
            keystore_manager,
            slashing_protection: Arc::new(SlashingProtectionAdapter::new_in_free_window(
                Arc::new(SlashingDb::open_in_memory().unwrap()),
                [0x11; 32],
            )),
            validator_manager: Arc::new(ValidatorManagerAdapter::new(Arc::clone(store))),
            doppelganger_monitor: monitor,
            remote_key_manager,
            config_manager: Arc::new(ValidatorConfigManagerAdapter::new(Arc::clone(store))),
            exit_manager: None,
            signing_quiesce: None,
            attesting_enabled_gauge: crate::metrics::RvcMetrics::for_test().attesting_enabled,
        },
        keymanager_api::KeymanagerSettings {
            token: token().into(),
            doppelganger_window: Duration::from_secs(768),
            ..Default::default()
        },
    )
}

fn token() -> String {
    "deadbeef".repeat(8)
}

/// The status of the first key in the response.
async fn send(router: axum::Router, method: &'static str, uri: &'static str, body: Value) -> Value {
    let request = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("Authorization", format!("Bearer {}", token()))
        .header("Content-Type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let mut body: Value = serde_json::from_slice(&bytes).unwrap();
    body["data"][0].take()
}

/// What is left of the key after the DELETE and the import both answered.
#[derive(Debug, PartialEq, Eq)]
struct Leftover {
    import_status: Value,
    delete_status: Value,
    loaded: bool,
    validator_row: bool,
    enable_task: bool,
    window: ForwardWindowStatus,
}

/// POST `import`, DELETE the key while the import is paused, then resume it.
async fn delete_before_on_import(uri: &'static str, import: Value, delete: Value) -> Leftover {
    let fixture = remote_and_keystore_fixture();
    let public = crypto::PublicKey::from_bytes(
        &hex::decode(delete["pubkeys"][0].as_str().unwrap().trim_start_matches("0x")).unwrap(),
    )
    .unwrap();
    let pk = public.to_bytes();
    let (keystores, keystore_imported, keystore_resume) = Paused::new(fixture.keystore);
    let (remotes, remote_imported, remote_resume) = Paused::new(Arc::clone(&fixture.remote));
    let server = server(&fixture.store, &fixture.machine, keystores, remotes);

    let (imported, resume) = if uri.ends_with("remotekeys") {
        (remote_imported, remote_resume)
    } else {
        (keystore_imported, keystore_resume)
    };
    let import = tokio::spawn(send(server.router(), "POST", uri, import));
    tokio::task::spawn_blocking(move || imported.recv_timeout(HANG_GUARD))
        .await
        .unwrap()
        .expect("the import pauses before on_import");
    let deleted = send(server.router(), "DELETE", uri, delete).await;
    resume.send(()).unwrap();

    Leftover {
        import_status: import.await.unwrap()["status"].clone(),
        delete_status: deleted["status"].clone(),
        loaded: fixture.composite.has_any_backend(&pk),
        validator_row: fixture.store.get_config(&pk).is_some(),
        enable_task: server.doppelganger_lifecycle().current_cancel_token(&pk).is_some(),
        window: fixture.machine.status(&public),
    }
}

fn nothing_left() -> Leftover {
    Leftover {
        import_status: "imported".into(),
        delete_status: "deleted".into(),
        loaded: false,
        validator_row: false,
        enable_task: false,
        window: ForwardWindowStatus::Unmonitored,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_before_on_import_leaves_nothing_of_a_keystore() {
    let sk = SecretKey::generate();
    let keystore = Keystore::encrypt(
        &sk,
        b"testpass",
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .unwrap();
    let leftover = delete_before_on_import(
        "/eth/v1/keystores",
        json!({ "keystores": [keystore.to_json().unwrap()], "passwords": ["testpass"] }),
        json!({ "pubkeys": [pubkey_hex(sk.public_key().to_bytes())] }),
    )
    .await;
    assert_eq!(leftover, nothing_left());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_before_on_import_leaves_nothing_of_a_remote_key() {
    let pubkey = pubkey_hex(SecretKey::generate().public_key().to_bytes());
    let leftover = delete_before_on_import(
        "/eth/v1/remotekeys",
        json!({ "remote_keys": [{ "pubkey": pubkey, "url": "https://1.1.1.1" }] }),
        json!({ "pubkeys": [pubkey] }),
    )
    .await;
    assert_eq!(leftover, nothing_left());
}

#[tokio::test]
async fn keystore_delete_keeps_a_remote_key_that_is_imported_after_its_check() {
    let fixture = remote_and_keystore_fixture();
    let public = SecretKey::generate().public_key();
    let pk = public.to_bytes();
    let remotes = ImportAfterCheck::new(&fixture.remote);
    let server = server(
        &fixture.store,
        &fixture.machine,
        Arc::new(fixture.keystore),
        Arc::clone(&remotes) as Arc<dyn RemoteKeyManager>,
    );
    let lifecycle = server.doppelganger_lifecycle();
    let (remote, on_import) = (Arc::clone(&fixture.remote), Arc::clone(&lifecycle));
    let import = move || {
        remote.import_remote_key(pk, "https://1.1.1.1".into()).expect("import");
        on_import.on_import(pk, ImportKind::Remote).expect("on_import");
    };
    assert!(remotes.import.set(Box::new(import)).is_ok());

    let log = tempfile::NamedTempFile::new().unwrap();
    let subscriber =
        tracing_subscriber::fmt().with_writer(Arc::new(log.reopen().unwrap())).finish();
    let delete = json!({ "pubkeys": [pubkey_hex(pk)] });
    let result = {
        let _guard = tracing::subscriber::set_default(subscriber);
        send(server.router(), "DELETE", "/eth/v1/keystores", delete).await
    };

    assert!(fixture.composite.has_remote_key(&pk), "the import ran, and the key stays");
    assert_eq!(
        result,
        json!({
            "status": "error",
            "message": "registered as a remote key; delete it through /eth/v1/remotekeys",
        })
    );
    let logs = std::fs::read_to_string(log.path()).unwrap();
    assert!(logs.contains("refusing a remote-only key on keystores DELETE"), "{logs}");
    let denylist = crate::deletion_denylist::DeletionDenylist::load(fixture.keystore_dir.path());
    assert!(!denylist.expect("denylist").contains(&pk), "the key is not on the denylist");
    let task = lifecycle.current_cancel_token(&pk).expect("the enable task stays");
    assert!(!task.is_cancelled());
    assert_ne!(fixture.machine.status(&public), ForwardWindowStatus::Unmonitored);
}

/// #911: the export of this DELETE does not have the history that came with the
/// import. The second DELETE has the key in its snapshot, and the first one must
/// not use that. The refusal keeps the enable task that the import armed.
#[tokio::test]
async fn keystore_delete_keeps_a_key_and_its_enable_task_when_only_another_delete_exports_it() {
    let fixture = remote_and_keystore_fixture();
    let secret = SecretKey::generate();
    let public = secret.public_key();
    let pk = public.to_bytes();
    let keystores = Arc::new(fixture.keystore);
    let remotes = ImportAfterCheck::new(&fixture.remote);
    let server = server(
        &fixture.store,
        &fixture.machine,
        Arc::clone(&keystores) as Arc<dyn KeystoreManager>,
        Arc::clone(&remotes) as Arc<dyn RemoteKeyManager>,
    );
    let lifecycle = server.doppelganger_lifecycle();
    let (composite, on_import) = (Arc::clone(&fixture.composite), Arc::clone(&lifecycle));
    let secret = parking_lot::Mutex::new(Some(secret));
    let import = move || {
        composite.add_local_key(secret.lock().take().expect("one import"));
        on_import.on_import(pk, ImportKind::Local).expect("on_import");
        assert_eq!(keystores.membership_for_delete(&[pk]), [pk], "the second DELETE starts");
    };
    assert!(remotes.import.set(Box::new(import)).is_ok());

    let delete = json!({ "pubkeys": [pubkey_hex(pk)] });
    let result = send(server.router(), "DELETE", "/eth/v1/keystores", delete).await;

    assert_eq!(
        result,
        json!({ "status": "error", "message": "not in the slashing-protection export; not deleted" })
    );
    assert!(fixture.composite.has_local_key(&pk), "the key stays");
    assert!(fixture.store.get_config(&pk).is_some(), "the validator row stays");
    let task = lifecycle.current_cancel_token(&pk).expect("the enable task stays");
    assert!(!task.is_cancelled(), "the enable task is not cancelled");
    assert_ne!(fixture.machine.status(&public), ForwardWindowStatus::Unmonitored);
}

/// #1187: an import holds `TrackedKeys` across its file writes and fsyncs. A
/// remote DELETE that waits for `TrackedKeys` must not hold `state_lock`, so
/// `state_lock` users on a tokio worker finish while the lock is held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn state_lock_users_do_not_wait_for_a_remote_delete_that_waits_for_tracked_keys() {
    let fixture = remote_and_keystore_fixture();
    let pk = SecretKey::generate().public_key().to_bytes();
    fixture
        .remote
        .import_remote_key(pk, "https://signer.example.com".into())
        .expect("remote import");
    let tracked_keys = Arc::clone(&fixture.tracked_keys);
    let server = server(
        &fixture.store,
        &fixture.machine,
        Arc::new(fixture.keystore),
        Arc::clone(&fixture.remote) as Arc<dyn RemoteKeyManager>,
    );

    let (held_tx, held_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let holder = std::thread::spawn({
        let tracked_keys = Arc::clone(&tracked_keys);
        move || {
            let _keys = tracked_keys.lock();
            held_tx.send(()).expect("the test holds the receiver");
            done_rx.recv_timeout(Duration::from_secs(5)).is_ok()
        }
    });
    held_rx.recv_timeout(HANG_GUARD).expect("the holder took TrackedKeys");
    let before = tracked_keys.contended();
    let delete = json!({ "pubkeys": [pubkey_hex(pk)] });
    let deleted = tokio::spawn(send(server.router(), "DELETE", "/eth/v1/remotekeys", delete));
    tokio::task::spawn_blocking({
        let tracked_keys = Arc::clone(&tracked_keys);
        move || tracked_keys.wait_until_contended(before)
    })
    .await
    .expect("the DELETE waits for TrackedKeys");

    let lifecycle = server.doppelganger_lifecycle();
    tokio::spawn(async move {
        let other = SecretKey::generate().public_key().to_bytes();
        lifecycle.on_import(other, ImportKind::Remote).expect("on_import");
        lifecycle.cancel_enable_on_disable(&other);
        let _ = done_tx.send(());
    })
    .await
    .expect("state_lock users");
    let done_first = tokio::task::spawn_blocking(move || holder.join().expect("holder thread"))
        .await
        .expect("holder join");

    assert!(done_first, "a state_lock user waited for a DELETE that waits for TrackedKeys");
    assert_eq!(deleted.await.expect("delete join")["status"], "deleted");
    assert!(!fixture.composite.has_remote_key(&pk));
}

/// #1187: the remote DELETE handler runs its teardown before the adapter
/// releases `TrackedKeys`. A key-set writer that starts in the teardown's
/// `cancel_monitoring` waits for it, so an import cannot land between the
/// removal and the teardown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_set_writer_that_starts_in_the_remote_delete_teardown_waits_for_it() {
    use std::sync::atomic::AtomicBool;

    let fixture = remote_and_keystore_fixture();
    let pk = SecretKey::generate().public_key().to_bytes();
    fixture.remote.import_remote_key(pk, "https://signer.example.com".into()).expect("import");
    let monitor = Arc::new(ForwardWindowMonitor::new(Arc::clone(&fixture.machine), Arc::new(|| 5)));
    let returned_in_teardown = Arc::new(parking_lot::Mutex::new(None));
    monitor.pause_once_before_cancel({
        let tracked_keys = Arc::clone(&fixture.tracked_keys);
        let returned_in_teardown = Arc::clone(&returned_in_teardown);
        move || {
            let before = tracked_keys.contended();
            let returned = Arc::new(AtomicBool::new(false));
            let writer = std::thread::spawn({
                let (tracked_keys, returned) = (Arc::clone(&tracked_keys), Arc::clone(&returned));
                move || {
                    drop(tracked_keys.lock());
                    returned.store(true, Ordering::SeqCst);
                }
            });
            wait_until_blocked_or_returned(&tracked_keys, before, &returned);
            *returned_in_teardown.lock() = Some((returned.load(Ordering::SeqCst), writer));
        }
    });
    let server = server_with_monitor(
        &fixture.store,
        monitor,
        Arc::new(fixture.keystore),
        Arc::clone(&fixture.remote) as Arc<dyn RemoteKeyManager>,
    );

    let delete = json!({ "pubkeys": [pubkey_hex(pk)] });
    let deleted = send(server.router(), "DELETE", "/eth/v1/remotekeys", delete).await;

    assert_eq!(deleted["status"], "deleted");
    let (returned, writer) =
        returned_in_teardown.lock().take().expect("the teardown ran its cancel");
    writer.join().expect("writer thread");
    assert!(!returned, "a key-set writer ran inside the remote DELETE teardown");
}
