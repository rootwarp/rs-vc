//! #1233: `DELETE /eth/v1/keystores` with a key of the gRPC remote signer, with
//! the production adapters behind the real router.
//!
//! The signer has no call that removes a key, so rvc cannot stop it from using
//! one. The DELETE refuses such a key: no export entry, no denylist write.

use std::time::Duration;

use http_body_util::BodyExt;
use keymanager_api::traits::{DeleteKeystoreError, DeleteRemoteKeyError};
use serde_json::{json, Value};
use tower::ServiceExt;

use super::export_floor::{chain_gvr, recorded_pubkeys};
use super::*;
use crate::deletion_denylist::DeletionDenylist;

const GRPC_REFUSAL: &str =
    "held by the gRPC remote signer; remove it from the remote signer configuration";

/// Longer than a test runs: an imported key keeps its doppelganger hold, and
/// no enable task changes its row during the test.
const HELD_WINDOW: Duration = Duration::from_secs(768);

pub(super) fn token() -> String {
    "deadbeef".repeat(8)
}

pub(super) fn server(
    keystore: KeystoreManagerAdapter,
    remote: Arc<dyn RemoteKeyManager>,
    store: &Arc<ValidatorStore>,
    db: Arc<SlashingDb>,
    doppelganger_window: Duration,
) -> keymanager_api::KeymanagerServer {
    keymanager_api::KeymanagerServer::new(
        keymanager_api::KeymanagerDeps {
            keystore_manager: Arc::new(keystore),
            slashing_protection: Arc::new(SlashingProtectionAdapter::new_in_free_window(
                db,
                chain_gvr(),
            )),
            validator_manager: Arc::new(ValidatorManagerAdapter::new(Arc::clone(store))),
            doppelganger_monitor: Arc::new(DoppelgangerDisabledMonitor::new()),
            remote_key_manager: remote,
            config_manager: Arc::new(ValidatorConfigManagerAdapter::new(Arc::clone(store))),
            exit_manager: None,
            signing_quiesce: None,
            attesting_enabled_gauge: crate::metrics::RvcMetrics::for_test().attesting_enabled,
        },
        keymanager_api::KeymanagerSettings {
            token: token().into(),
            doppelganger_window,
            ..Default::default()
        },
    )
}

/// Registers `pk` with the gRPC remote signer too, as boot does for a key that
/// is also in the keystore directory.
fn add_grpc_registration(composite: &CompositeSigner, pk: Pubkey) {
    composite.add_grpc_remote_signer(vec![pk], Arc::new(LocalSigner::new(KeyManager::new())));
}

fn file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

pub(super) fn encrypted(secret: &SecretKey) -> Value {
    let keystore = Keystore::encrypt(
        secret,
        b"testpass",
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .unwrap();
    json!({ "keystores": [keystore.to_json().unwrap()], "passwords": ["testpass"] })
}

pub(super) async fn send(
    router: axum::Router,
    method: &'static str,
    uri: &'static str,
    body: Value,
) -> Value {
    let request = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("Authorization", format!("Bearer {}", token()))
        .header("Content-Type", "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

/// K is a gRPC remote key as boot registers it: in `grpc_remote` and in the
/// `PubkeyMap`, with a slashing history. L is an imported keystore with a
/// history. One DELETE of `[K, L]` refuses K and deletes L.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keystore_delete_refuses_a_grpc_key_and_still_deletes_a_local_key() {
    let fixture = remote_and_keystore_fixture();
    let grpc = add_grpc_remote_key(&fixture.composite).public_key();
    let grpc_pk = grpc.to_bytes();
    fixture.pubkey_map.write().insert(grpc_pk, grpc);
    let local = SecretKey::generate();
    let local_pk = local.public_key().to_bytes();
    let (grpc_hex, local_hex) = (pubkey_hex(grpc_pk), pubkey_hex(local_pk));

    let db = Arc::new(SlashingDb::open_in_memory().unwrap());
    for hex_key in [&grpc_hex, &local_hex] {
        db.seed_attestation(hex_key, 3, 4, None, &chain_gvr()).expect("attestation");
    }
    let server =
        server(fixture.keystore, fixture.remote.clone(), &fixture.store, db, Duration::ZERO);
    let imported = send(server.router(), "POST", "/eth/v1/keystores", encrypted(&local)).await;
    assert_eq!(imported["data"][0]["status"], "imported", "{imported}");

    let delete = json!({ "pubkeys": [grpc_hex, local_hex] });
    let body = send(server.router(), "DELETE", "/eth/v1/keystores", delete).await;

    assert_eq!(
        body["data"],
        json!([
            { "status": "error", "message": GRPC_REFUSAL },
            { "status": "deleted" },
        ]),
        "{body}"
    );
    let interchange: Value =
        serde_json::from_str(body["slashing_protection"].as_str().expect("interchange"))
            .expect("json");
    assert_eq!(recorded_pubkeys(&interchange), vec![local_hex.as_str()], "only L is exported");
    let denylist = DeletionDenylist::load(fixture.keystore_dir.path()).expect("denylist");
    assert!(!denylist.contains(&grpc_pk), "K is not on the denylist");
    assert!(denylist.contains(&local_pk), "L is on the denylist");
    assert!(fixture.composite.has_grpc_remote(&grpc_pk), "K stays a gRPC remote key");
    assert!(fixture.pubkey_map.read().contains_key(&grpc_pk), "K stays in the PubkeyMap");
    assert!(!fixture.composite.has_local_key(&local_pk), "L is deleted");
}

/// The adapter refuses K under its own lock too, for a caller that skips the
/// handler checks.
#[test]
fn adapter_delete_of_a_grpc_key_is_refused_and_writes_no_denylist() {
    let fixture = remote_and_keystore_fixture();
    let grpc_pk = add_grpc_remote_key(&fixture.composite).public_key().to_bytes();

    for result in [
        fixture.keystore.delete_keystore(&grpc_pk),
        fixture.keystore.delete_exported_keystore(&grpc_pk, &[]),
    ] {
        assert!(matches!(result, Err(DeleteKeystoreError::GrpcRemoteKey)), "{result:?}");
    }
    let denylist = DeletionDenylist::load(fixture.keystore_dir.path()).expect("denylist");
    assert!(!denylist.contains(&grpc_pk), "K is not on the denylist");
    assert!(fixture.composite.has_grpc_remote(&grpc_pk), "K stays a gRPC remote key");
}

/// D is local and gRPC. The adapter refuses D even when D is in the snapshot.
#[test]
fn adapter_delete_of_a_local_and_grpc_key_is_refused() {
    let fixture = remote_and_keystore_fixture();
    let dual = SecretKey::generate();
    let pk = dual.public_key().to_bytes();
    fixture.composite.add_local_key(dual);
    add_grpc_registration(&fixture.composite, pk);

    for result in [
        fixture.keystore.delete_keystore(&pk),
        fixture.keystore.delete_exported_keystore(&pk, &[pk]),
    ] {
        assert!(matches!(result, Err(DeleteKeystoreError::GrpcRemoteKey)), "{result:?}");
    }
    let denylist = DeletionDenylist::load(fixture.keystore_dir.path()).expect("denylist");
    assert!(!denylist.contains(&pk), "D is not on the denylist");
    assert!(fixture.composite.has_local_key(&pk), "D stays a local key");
}

/// D is a local keystore and a gRPC remote key: boot registers both, and the
/// signer uses the gRPC signer for D. The DELETE refuses D and changes
/// nothing: no export entry, no file removal, no denylist write, and the row
/// keeps its doppelganger hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keystore_delete_refuses_a_key_that_is_both_local_and_grpc() {
    let fixture = remote_and_keystore_fixture();
    let dual = SecretKey::generate();
    let pk = dual.public_key().to_bytes();
    let db = Arc::new(SlashingDb::open_in_memory().unwrap());
    db.seed_attestation(&pubkey_hex(pk), 3, 4, None, &chain_gvr()).expect("attestation");
    let server = server(fixture.keystore, fixture.remote.clone(), &fixture.store, db, HELD_WINDOW);
    let imported = send(server.router(), "POST", "/eth/v1/keystores", encrypted(&dual)).await;
    assert_eq!(imported["data"][0]["status"], "imported", "{imported}");
    add_grpc_registration(&fixture.composite, pk);
    let files = file_names(fixture.keystore_dir.path());
    let row = fixture.store.get_config(&pk).expect("validator row");
    assert!(!row.enabled && row.doppelganger_hold_until.is_some(), "D is held: {row:?}");
    let row = format!("{row:?}");

    let delete = json!({ "pubkeys": [pubkey_hex(pk)] });
    let body = send(server.router(), "DELETE", "/eth/v1/keystores", delete).await;

    assert_eq!(body["data"], json!([{ "status": "error", "message": GRPC_REFUSAL }]), "{body}");
    let interchange: Value =
        serde_json::from_str(body["slashing_protection"].as_str().expect("interchange"))
            .expect("json");
    assert_eq!(recorded_pubkeys(&interchange), Vec::<&str>::new(), "nothing is exported");
    let denylist = DeletionDenylist::load(fixture.keystore_dir.path()).expect("denylist");
    assert!(!denylist.contains(&pk), "D is not on the denylist");
    assert_eq!(file_names(fixture.keystore_dir.path()), files, "no file is removed");
    let row_after = format!("{:?}", fixture.store.get_config(&pk).expect("validator row"));
    assert_eq!(row_after, row, "the validator row is unchanged");
    assert!(fixture.composite.has_local_key(&pk), "D stays a local key");
    assert!(fixture.composite.has_grpc_remote(&pk), "D stays a gRPC remote key");
}

/// A `RemoteKeyManager` that keeps the default `has_grpc_remote_key`, so the
/// handler does not see the gRPC key and only the adapter refuses it.
struct GrpcBlind(Arc<RemoteKeyManagerAdapter>);

impl RemoteKeyManager for GrpcBlind {
    fn list_remote_keys(&self) -> Vec<(Pubkey, String)> {
        self.0.list_remote_keys()
    }

    fn has_remote_key(&self, pubkey: &Pubkey) -> bool {
        self.0.has_remote_key(pubkey)
    }

    fn import_remote_key(&self, pubkey: Pubkey, url: String) -> Result<(), ImportRemoteKeyError> {
        self.0.import_remote_key(pubkey, url)
    }

    fn delete_remote_key(&self, pubkey: &Pubkey) -> Result<bool, DeleteRemoteKeyError> {
        self.0.delete_remote_key(pubkey)
    }
}

/// The adapter refusal is logged like the other refusals.
#[tokio::test]
async fn an_adapter_refusal_of_a_grpc_key_is_logged() {
    let fixture = remote_and_keystore_fixture();
    let pk = add_grpc_remote_key(&fixture.composite).public_key().to_bytes();
    let db = Arc::new(SlashingDb::open_in_memory().unwrap());
    let remote = Arc::new(GrpcBlind(Arc::clone(&fixture.remote)));
    let server = server(fixture.keystore, remote, &fixture.store, db, Duration::ZERO);

    let log = tempfile::NamedTempFile::new().unwrap();
    let subscriber =
        tracing_subscriber::fmt().with_writer(Arc::new(log.reopen().unwrap())).finish();
    let delete = json!({ "pubkeys": [pubkey_hex(pk)] });
    let body = {
        let _guard = tracing::subscriber::set_default(subscriber);
        send(server.router(), "DELETE", "/eth/v1/keystores", delete).await
    };

    assert_eq!(body["data"], json!([{ "status": "error", "message": GRPC_REFUSAL }]), "{body}");
    let logs = std::fs::read_to_string(log.path()).unwrap();
    assert!(logs.contains("refusing a gRPC remote signer key on keystores DELETE"), "{logs}");
    let denylist = DeletionDenylist::load(fixture.keystore_dir.path()).expect("denylist");
    assert!(!denylist.contains(&pk), "K is not on the denylist");
}
