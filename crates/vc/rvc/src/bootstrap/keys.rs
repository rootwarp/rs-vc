//! Bootstrap phase: load signing keys (keystore-dir, secret providers, gRPC,
//! Web3Signer).
//!
//! Extracted from `bin/rvc` startup so ownership is linear (no
//! `Arc::try_unwrap` dances) and denylist / gRPC behavior can be unit-tested
//! without spawning the binary.

use std::collections::HashSet;
use std::sync::{Arc, LazyLock};

use crypto::{CompositeSigner, KeyManager, LocalSigner, PublicKey};
use grpc_signer::{GrpcRemoteSigner, GrpcRemoteSignerConfig};
use observability::logging::TruncatedPubkey;
use remote_signer_client::{fetch_public_keys, RemoteSigner, RemoteSignerConfig};
use secret_provider::SecretProvider;
use tracing::{error, info, warn};

use super::BootstrapError;
use crate::config::{log_url, Config, ConfigError, ServiceBuilder};
use crate::deletion_denylist::DeletionDenylist;
use crate::metrics::{RVC_METRICS, SECRET_PROVIDER_METRICS};
use crate::orchestrator::PubkeyMap;
use crate::web3signer_keys::parse_listed_pubkey;

/// Handles produced by [`load_signing_keys`].
///
/// Held as locals by the binary composition root until a future `run()` moves
/// them into [`super::BootstrapCtx`].
pub struct LoadedKeys {
    /// Shared composite signer (local keystore/provider keys + optional gRPC).
    pub composite_signer: Arc<CompositeSigner>,
    /// Keystore-dir key count after denylist filter (health metric; excludes
    /// secret-provider and gRPC remote keys — matches prior `run_validator`).
    pub validator_count: usize,
    /// Local (keystore-dir + secret-provider) public keys as raw 48-byte sets.
    /// Used by secret-provider refresh as the “already known” set. gRPC remote
    /// pubkeys are not included.
    pub local_pubkeys: HashSet<[u8; 48]>,
    /// Pubkey map for enablement, duties, and keymanager adapters. Includes
    /// local keys and, when connect succeeds, gRPC remote pubkeys.
    pub pubkey_map: PubkeyMap,
    /// Configured secret providers (may be empty). Retained for refresh wiring.
    pub secret_providers: Vec<Arc<dyn SecretProvider>>,
    /// Keys loaded from the Web3Signer of `keymanager.remote_signer_url`. They
    /// are also in `pubkey_map` and on `composite_signer`. The Keymanager API
    /// lists them as read-only remote keys.
    pub web3signer_keys: Vec<[u8; 48]>,
    /// Connected gRPC remote signer when configured and connect succeeded.
    /// Connect failure is non-fatal (`None` and a warning) and terminal for
    /// this startup: the connection is not retried.
    pub grpc_signer: Option<Arc<GrpcRemoteSigner>>,
}

/// Load local keys, then connect a configured gRPC remote signer, then build
/// the [`PubkeyMap`] and [`CompositeSigner`].
///
/// Order: keystore-dir, secret providers, gRPC connect, then
/// [`ServiceBuilder::build_pubkey_map`] and `local_pubkeys`. Remote pubkeys
/// that parse as BLS points and are not denylisted are inserted into
/// `PubkeyMap` and registered on the composite signer. They are not added to
/// `local_pubkeys` (the secret-provider refresh known-set).
///
/// `denylist` skips Keymanager-deleted pubkeys for keystore-dir, secret
/// providers, and gRPC `ListPublicKeys` (SEC-1b).
///
/// A gRPC connect failure is logged as `Failed to connect to gRPC remote
/// signer` and is terminal for this startup: the connection is not retried.
/// TLS material that cannot be read is fatal.
pub async fn load_signing_keys(
    config: &Config,
    denylist: &DeletionDenylist,
) -> Result<LoadedKeys, BootstrapError> {
    let builder = ServiceBuilder::new(config.clone());
    let denylist_snapshot = denylist.snapshot();

    // Keystore-dir load (non-fatal on failure: continue with empty manager).
    let key_manager = match builder.build_key_manager_owned_filtered(Some(&denylist_snapshot)) {
        Ok(km) => {
            let validator_count = km.len();
            info!(count = validator_count, "Loaded validator keys");
            km
        }
        Err(e @ ConfigError::ImportSecret { .. }) => return Err(e.into()),
        Err(e) => {
            warn!("Failed to load keys, continuing without validators: {}", e);
            KeyManager::new()
        }
    };

    // Register the secret provider metrics before any provider call, also when
    // no provider is configured.
    LazyLock::force(&SECRET_PROVIDER_METRICS);

    // Load keys from cloud secret providers (if configured), consulting denylist.
    let secret_providers: Vec<Arc<dyn SecretProvider>> =
        builder.build_secret_providers().await?.into_iter().map(Arc::from).collect();
    add_remote_keys(config, &builder, key_manager, secret_providers, &denylist_snapshot).await
}

/// Add the keys of the secret providers and of the gRPC signer to the keystore-dir keys.
async fn add_remote_keys(
    config: &Config,
    builder: &ServiceBuilder,
    mut key_manager: KeyManager,
    secret_providers: Vec<Arc<dyn SecretProvider>>,
    denylist_snapshot: &HashSet<[u8; 48]>,
) -> Result<LoadedKeys, BootstrapError> {
    let validator_count = key_manager.len();
    if !secret_providers.is_empty() {
        let ksm = secret_provider::KeySourceManager::from_arc(
            secret_providers.clone(),
            SECRET_PROVIDER_METRICS.clone(),
        )
        .with_strict(config.secret_provider.strict);
        let summary = ksm
            .load_all_except(&mut key_manager, Some(denylist_snapshot))
            .await
            .map_err(|e| crate::config::ConfigError::SecretProviderError(e.to_string()))?;
        let mut total_loaded = 0usize;
        let mut total_skipped = 0usize;
        let mut total_errors = 0usize;
        for ps in &summary.per_provider {
            info!(
                provider = %ps.name,
                loaded = ps.loaded,
                skipped = ps.skipped,
                "Loaded keys from cloud provider"
            );
            total_loaded += ps.loaded;
            total_skipped += ps.skipped;
            total_errors += ps.errors.len();
        }
        info!(
            loaded = total_loaded,
            providers = summary.per_provider.len(),
            skipped = total_skipped,
            errors = total_errors,
            "Loaded keys from cloud providers"
        );
    }

    // Connect before the pubkey map so remote keys can be inserted without
    // joining `local_pubkeys` (secret-provider refresh known-set).
    let connected = connect_grpc_remote_signer(config).await?;

    let pubkey_map = builder.build_pubkey_map(&key_manager);
    let local_pubkeys: HashSet<[u8; 48]> =
        key_manager.list_public_keys().iter().map(|pk| pk.to_bytes()).collect();

    // Owned KeyManager → LocalSigner → CompositeSigner (no Arc::try_unwrap).
    let local_signer = LocalSigner::new(key_manager);
    let composite_signer = Arc::new(CompositeSigner::new(local_signer));

    let grpc_signer = match connected {
        Some((signer, remote_pubkeys)) => {
            let accepted = accept_remote_pubkeys(&remote_pubkeys, denylist_snapshot, "gRPC");
            let accepted = insert_remote_pubkeys(&pubkey_map, accepted);
            composite_signer.add_grpc_remote_signer(accepted, signer.clone());
            Some(signer)
        }
        None => None,
    };

    // After the local and gRPC keys: a key that they hold is not loaded again.
    let web3signer_keys =
        load_web3signer_keys(config, &composite_signer, &pubkey_map, denylist_snapshot).await;

    super::signer_probe::probe_configured_remote_signer(config, &RVC_METRICS).await;

    Ok(LoadedKeys {
        composite_signer,
        validator_count,
        local_pubkeys,
        pubkey_map,
        secret_providers,
        web3signer_keys,
        grpc_signer,
    })
}

/// Connect the configured gRPC remote signer.
///
/// The success arm populates [`PubkeyMap`] with listed pubkeys that parse as
/// BLS points and are not on the deletion denylist. Those keys are registered
/// on the composite signer and are not added to `local_pubkeys`. The failure
/// arm is terminal for this startup — the connection is not retried
/// (`Ok(None)` after a warning). TLS material that cannot be read is still
/// fatal.
async fn connect_grpc_remote_signer(
    config: &Config,
) -> Result<Option<(Arc<GrpcRemoteSigner>, Vec<[u8; 48]>)>, BootstrapError> {
    let Some(ref grpc_url) = config.grpc_signer.url else {
        return Ok(None);
    };

    info!(url = %log_url(grpc_url), "Configuring gRPC remote signer");

    let mut grpc_config = GrpcRemoteSignerConfig::new(grpc_url.clone());

    if let (Some(ref cert_path), Some(ref key_path), Some(ref ca_path)) =
        (&config.grpc_signer.tls_cert, &config.grpc_signer.tls_key, &config.grpc_signer.tls_ca_cert)
    {
        let cert = std::fs::read(cert_path).map_err(|e| {
            crate::config::ConfigError::PasswordReadError(format!(
                "failed to read gRPC signer TLS cert: {e}"
            ))
        })?;
        let key = std::fs::read(key_path).map_err(|e| {
            crate::config::ConfigError::PasswordReadError(format!(
                "failed to read gRPC signer TLS key: {e}"
            ))
        })?;
        let ca_cert = std::fs::read(ca_path).map_err(|e| {
            crate::config::ConfigError::PasswordReadError(format!(
                "failed to read gRPC signer TLS CA cert: {e}"
            ))
        })?;
        grpc_config = grpc_config.with_tls(cert, key, ca_cert);
    }

    // Log the v2 gRPC contract version and validate the signer is running v2.
    info!("signer contract: v2 (typed RPCs)");

    match GrpcRemoteSigner::connect(grpc_config).await {
        Ok(signer) => {
            let remote_pubkeys = signer.public_keys();
            info!(
                url = %log_url(grpc_url),
                key_count = remote_pubkeys.len(),
                "gRPC remote signer connected (v2 typed RPCs)"
            );
            Ok(Some((Arc::new(signer), remote_pubkeys)))
        }
        Err(e) => {
            // Terminal for this startup: nothing retries the connection.
            warn!(
                url = %log_url(grpc_url),
                error = %e,
                "Failed to connect to gRPC remote signer"
            );
            Ok(None)
        }
    }
}

/// Pubkeys that belong in `PubkeyMap` and on the composite signer.
///
/// Denylisted keys and points that fail [`PublicKey::from_bytes`] are omitted.
/// Each distinct rejected point is logged once. `source` names the signer in
/// the log (`gRPC` or `Web3Signer`).
fn accept_remote_pubkeys(
    remote_pubkeys: &[[u8; 48]],
    denylist: &HashSet<[u8; 48]>,
    source: &str,
) -> Vec<([u8; 48], PublicKey)> {
    let mut accepted = Vec::new();
    let mut warned_denied = HashSet::new();
    let mut warned_invalid = HashSet::new();
    for bytes in remote_pubkeys {
        if denylist.contains(bytes) {
            if warned_denied.insert(*bytes) {
                warn!(
                    pubkey = %TruncatedPubkey::new(&format!("0x{}", hex::encode(bytes))),
                    "Skipping denylisted {source} remote pubkey"
                );
            }
            continue;
        }
        match PublicKey::from_bytes(bytes) {
            Ok(pk) => accepted.push((*bytes, pk)),
            Err(e) => {
                if warned_invalid.insert(*bytes) {
                    warn!(
                        pubkey = %TruncatedPubkey::new(&format!("0x{}", hex::encode(bytes))),
                        error = %e,
                        "{source} remote pubkey is not a valid BLS key; omitted from PubkeyMap and the signer"
                    );
                }
            }
        }
    }
    accepted
}

/// Insert `accepted` into `pubkey_map` and return their raw bytes.
fn insert_remote_pubkeys(
    pubkey_map: &PubkeyMap,
    accepted: Vec<([u8; 48], PublicKey)>,
) -> Vec<[u8; 48]> {
    let bytes = accepted.iter().map(|(bytes, _)| *bytes).collect();
    if !accepted.is_empty() {
        pubkey_map.write().extend(accepted);
    }
    bytes
}

/// Register the keys of the Web3Signer at `keymanager.remote_signer_url`.
///
/// Lists `GET /api/v1/eth2/publicKeys` once. Entries that do not parse,
/// denylisted keys, and keys that a local key or the gRPC signer already holds
/// are skipped. The other keys go into `PubkeyMap` and on the composite signer
/// on the typed request path. Thus boot doppelganger detection, the
/// validator-store registration and slashing protection apply to them as to
/// the other startup keys.
///
/// A failed listing is logged, and boot loads no Web3Signer key. The
/// Web3Signer key refresh ([`crate::web3signer_keys`]) lists the keys again
/// later. Returns the keys loaded.
async fn load_web3signer_keys(
    config: &Config,
    composite_signer: &CompositeSigner,
    pubkey_map: &PubkeyMap,
    denylist: &HashSet<[u8; 48]>,
) -> Vec<[u8; 48]> {
    let Some(url) = config.keymanager.remote_signer_url.as_deref() else {
        return Vec::new();
    };
    let signer_config = RemoteSignerConfig::new(url);
    let listed = match fetch_public_keys(&signer_config).await {
        Ok(listed) => listed,
        Err(e) => {
            error!(
                url = %log_url(url),
                error = %e,
                "Failed to list the keys of the Web3Signer; no Web3Signer key is loaded"
            );
            return Vec::new();
        }
    };

    let mut malformed = 0usize;
    let mut held_elsewhere = 0usize;
    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    for entry in &listed {
        let Some(bytes) = parse_listed_pubkey(entry) else {
            malformed += 1;
            continue;
        };
        if !seen.insert(bytes) {
            continue;
        }
        if composite_signer.has_any_backend(&bytes) {
            held_elsewhere += 1;
            warn!(
                pubkey = %TruncatedPubkey::new(&format!("0x{}", hex::encode(bytes))),
                "Web3Signer key is already loaded from another source; not loaded from the Web3Signer"
            );
            continue;
        }
        candidates.push(bytes);
    }
    if malformed > 0 {
        warn!(malformed, "Web3Signer listed entries that are not BLS public keys; skipped");
    }

    let accepted = accept_remote_pubkeys(&candidates, denylist, "Web3Signer");
    let keys: Vec<[u8; 48]> = accepted.iter().map(|(bytes, _)| *bytes).collect();
    let signer = match RemoteSigner::new(signer_config, keys) {
        Ok(signer) => Arc::new(signer),
        Err(e) => {
            error!(
                url = %log_url(url),
                error = %e,
                "Failed to configure the Web3Signer client; no Web3Signer key is loaded"
            );
            return Vec::new();
        }
    };
    let loaded = insert_remote_pubkeys(pubkey_map, accepted);
    for bytes in &loaded {
        composite_signer.add_remote_key(*bytes, Arc::clone(&signer));
    }
    info!(
        url = %log_url(url),
        listed = listed.len(),
        loaded = loaded.len(),
        already_loaded = held_elsewhere,
        malformed,
        "Loaded the keys of the Web3Signer"
    );
    loaded
}

#[cfg(test)]
// RF1-12: tests mutate env via unsafe set_var/remove_var for plaintext gRPC gate.
#[allow(unsafe_code)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crypto::{EncryptionKdf, Keystore, SecretKey, Signer};
    use grpc_signer::{SignerServiceServerV2, SignerServiceV2};
    use std::io::Write;
    use std::net::SocketAddr;
    use tempfile::TempDir;
    use tokio::net::TcpListener;
    use tonic::{Request, Response, Status};

    use grpc_signer::proto::signer_v2::{
        GetStatusRequest, GetStatusResponse, ListPublicKeysRequest, ListPublicKeysResponse,
        SignAggregateAndProofRequest, SignAttestationDataRequest, SignBeaconBlockRequest,
        SignBlindedBeaconBlockRequest, SignBlockHeaderRequest, SignBuilderRegistrationRequest,
        SignContributionAndProofRequest, SignRandaoRevealRequest, SignResponse, SignRootRequest,
        SignSyncAggregatorSelectionDataRequest, SignSyncCommitteeMessageRequest,
        SignVoluntaryExitRequest,
    };

    const PASSWORD: &str = "rf5-05-testpass";

    fn write_password_file(dir: &TempDir) -> std::path::PathBuf {
        let path = dir.path().join("password.txt");
        // Wildcard so any keystore decrypts without per-pubkey lines.
        std::fs::write(&path, format!("*={PASSWORD}\n")).unwrap();
        path
    }

    fn write_keystore(dir: &std::path::Path, sk: &SecretKey) -> [u8; 48] {
        let keystore = Keystore::encrypt(
            sk,
            PASSWORD.as_bytes(),
            "m/12381/3600/0/0/0",
            EncryptionKdf::scrypt_cheap_for_tests(),
        )
        .expect("encrypt keystore");
        let json = serde_json::to_string(&keystore).expect("serialize keystore");
        let pk = sk.public_key().to_bytes();
        let filename = format!("keystore-0x{}.json", hex::encode(pk));
        std::fs::write(dir.join(filename), json).unwrap();
        pk
    }

    fn base_config(keystore_path: std::path::PathBuf, password_file: std::path::PathBuf) -> Config {
        Config {
            keystore_path,
            password_file: Some(password_file),
            disable_keystore_locking: true,
            allow_fresh_db: true,
            ..Default::default()
        }
    }

    /// The status codes of `/health` and `/readyz` for these keys.
    ///
    /// All else must be ready, so that only the keys decide the codes.
    async fn readiness(keys: &LoadedKeys) -> [u16; 2] {
        let slashing_db = Arc::new(slashing::SlashingDb::open_in_memory().unwrap());
        // A node that was not polled yet counts as live.
        let nodes = bn_manager::BnManagerConfig::new(vec!["http://127.0.0.1:1".into()]);
        let health = crate::bootstrap::health::LiveHealth {
            bn_manager: Arc::new(bn_manager::BnManager::for_test(nodes).unwrap()),
            pubkey_map: Arc::clone(&keys.pubkey_map),
            slashing_db: Arc::downgrade(&slashing_db),
            slot_clock: Arc::new(timing::MockSlotClock::new(
                1_606_824_023,
                std::time::Duration::from_secs(12),
                32,
            )),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(metrics::serve_metrics_on(listener, health));

        let health = reqwest::get(format!("http://{addr}/health")).await.unwrap();
        let health_code = health.status().as_u16();
        let body: serde_json::Value =
            serde_json::from_str(&health.text().await.unwrap()).expect("/health gives JSON");
        assert_eq!(body["beacon_connected"], true, "{body}");
        assert_eq!(body["slashing_db_initialized"], true, "{body}");
        assert_eq!(body["validators_loaded"], keys.pubkey_map.read().len(), "{body}");

        let readyz = reqwest::get(format!("http://{addr}/readyz")).await.unwrap();
        [health_code, readyz.status().as_u16()]
    }

    #[tokio::test]
    async fn test_rvc_is_ready_with_only_secret_provider_keys() {
        let dir = TempDir::new().unwrap();
        let config = base_config(dir.path().join("keys"), write_password_file(&dir));
        let provider = secret_provider::MockSecretProvider {
            name: "mock".into(),
            keys: vec![(
                secret_provider::SecretKeyEntry { id: "key".into(), pubkey_hex: None },
                Ok(secret_provider::KeyMaterial::raw_key(&[1; 32])),
            )],
            list_error: None,
        };

        let loaded = add_remote_keys(
            &config,
            &ServiceBuilder::new(config.clone()),
            KeyManager::new(),
            vec![Arc::new(provider)],
            &HashSet::new(),
        )
        .await
        .expect("load the provider key");

        assert_eq!(loaded.validator_count, 0, "the keystore folder has no key");
        assert_eq!(readiness(&loaded).await, [200, 200]);
    }

    #[tokio::test]
    async fn test_load_signing_keys_returns_owned_composite_signer_without_try_unwrap() {
        let dir = TempDir::new().unwrap();
        let ks_dir = dir.path().join("keys");
        std::fs::create_dir_all(&ks_dir).unwrap();
        // Empty keystore dir → NoKeystoreFiles → non-fatal empty manager.
        let password_file = write_password_file(&dir);
        let config = base_config(ks_dir, password_file);
        let denylist = DeletionDenylist::empty_at(dir.path().join(".rvc.deleted_keys"));

        let loaded = load_signing_keys(&config, &denylist)
            .await
            .expect("empty keystore continues with zero validators");

        assert_eq!(loaded.validator_count, 0);
        assert!(loaded.local_pubkeys.is_empty());
        assert!(loaded.grpc_signer.is_none());
        assert!(loaded.secret_providers.is_empty());
        // CompositeSigner is usable Arc without any try_unwrap in this phase.
        assert_eq!(Signer::public_keys(loaded.composite_signer.as_ref()).len(), 0);
        assert_eq!(Arc::strong_count(&loaded.composite_signer), 1);
        assert_eq!(readiness(&loaded).await, [503, 503], "rvc without a key is not ready");
    }

    #[tokio::test]
    async fn test_load_signing_keys_skips_denylisted_pubkeys() {
        let dir = TempDir::new().unwrap();
        let ks_dir = dir.path().join("keys");
        std::fs::create_dir_all(&ks_dir).unwrap();
        let password_file = write_password_file(&dir);

        let kept = SecretKey::generate();
        let denied = SecretKey::generate();
        let kept_pk = write_keystore(&ks_dir, &kept);
        let denied_pk = write_keystore(&ks_dir, &denied);

        let denylist_path = dir.path().join(".rvc.deleted_keys");
        {
            let mut f = std::fs::File::create(&denylist_path).unwrap();
            writeln!(f, "0x{}", hex::encode(denied_pk)).unwrap();
        }
        let denylist = DeletionDenylist::load(dir.path()).expect("load denylist");
        assert!(denylist.contains(&denied_pk));

        let config = base_config(ks_dir, password_file);
        let loaded = load_signing_keys(&config, &denylist).await.expect("load keys");

        assert_eq!(loaded.validator_count, 1);
        assert!(loaded.local_pubkeys.contains(&kept_pk));
        assert!(!loaded.local_pubkeys.contains(&denied_pk));
        assert!(loaded.composite_signer.has_local_key(&kept_pk));
        assert!(!loaded.composite_signer.has_local_key(&denied_pk));
    }

    /// A mode `0644` import secret aborts startup. Other key-load errors stay non-fatal.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_load_signing_keys_aborts_on_a_world_readable_import_secret() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let dir = TempDir::new().unwrap();
        let ks_dir = dir.path().join("keys");
        std::fs::create_dir_all(&ks_dir).unwrap();
        let password_file = write_password_file(&dir);
        let secrets = ks_dir.join(Config::IMPORT_SECRETS_DIR);
        std::fs::create_dir(&secrets).unwrap();
        let mut dir_perms = std::fs::metadata(&secrets).unwrap().permissions();
        dir_perms.set_mode(0o700);
        std::fs::set_permissions(&secrets, dir_perms).unwrap();
        let secret = "world-readable-import-secret";
        let name = format!("0x{}", "ab".repeat(48));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(secrets.join(&name))
            .unwrap();
        write!(file, "{secret}").unwrap();
        let config = base_config(ks_dir, password_file);
        let denylist = DeletionDenylist::empty_at(dir.path().join(".rvc.deleted_keys"));
        let err = match load_signing_keys(&config, &denylist).await {
            Err(err) => err,
            Ok(_) => panic!("a 0644 import secret aborts startup"),
        };
        let msg = err.to_string();
        assert!(msg.contains("file permissions must be 0600"), "{msg}");
        assert!(msg.contains(&name), "{msg}");
        assert!(!msg.contains(secret), "{msg}");
    }

    /// Canonical symlink or FIFO alone, plus a secret and no other json, fails boot.
    ///
    /// `in-dir-*` targets sit inside the keystore directory, so only the
    /// regular-file rule refuses them. Each load runs on a helper thread, so a
    /// regression that opens the FIFO hangs there and fails the hang guard.
    #[cfg(unix)]
    #[test]
    fn test_load_signing_keys_aborts_on_a_lone_canonical_symlink() {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        for kind in ["outside", "dangling", "directory", "fifo", "in-dir-directory", "in-dir-fifo"]
        {
            let dir = TempDir::new().unwrap();
            let ks = dir.path().join("k");
            std::fs::create_dir(&ks).unwrap();
            let outside_pk = kind == "outside";
            let pk = if outside_pk {
                write_keystore(dir.path(), &SecretKey::generate())
            } else {
                [0xcd; 48]
            };
            let secret = if outside_pk { PASSWORD } else { "lone-symlink-secret" };
            let name = format!("0x{}", hex::encode(pk));
            let link = ks.join(format!("{name}.json"));
            let target = if outside_pk {
                dir.path().join(format!("keystore-0x{}.json", hex::encode(pk)))
            } else if let Some(in_dir) = kind.strip_prefix("in-dir-") {
                ks.join(in_dir)
            } else {
                dir.path().join(kind)
            };
            if kind.ends_with("directory") {
                std::fs::create_dir(&target).unwrap();
            } else if kind.ends_with("fifo") {
                let c_path = std::ffi::CString::new(target.to_str().unwrap()).unwrap();
                // SAFETY: mkfifo only creates a named pipe at this temp path.
                assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
            }
            let dest = if kind == "dangling" { "missing" } else { target.to_str().unwrap() };
            std::os::unix::fs::symlink(dest, &link).unwrap();
            let secrets = ks.join(Config::IMPORT_SECRETS_DIR);
            std::fs::create_dir(&secrets).unwrap();
            std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true).mode(0o600);
            write!(opts.open(secrets.join(&name)).unwrap(), "{secret}").unwrap();
            let config = base_config(ks, write_password_file(&dir));
            let denylist = DeletionDenylist::empty_at(dir.path().join("d"));
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                let loaded = runtime.block_on(load_signing_keys(&config, &denylist));
                let _ = tx.send(loaded.map(|_| ()).map_err(|e| e.to_string()));
            });
            let msg = rx
                .recv_timeout(std::time::Duration::from_secs(30))
                .unwrap_or_else(|e| panic!("{kind}: load_signing_keys did not return: {e}"))
                .expect_err(kind);
            assert!(msg.contains("keystore is corrupt") && msg.contains(&name), "{kind}: {msg}");
            assert!(!msg.contains(secret), "{kind}: {msg}");
            assert!(!msg.contains("No keystore files"), "{kind}: {msg}");
            assert!(!msg.contains("has no keystore"), "{kind}: {msg}");
        }
    }

    #[tokio::test]
    async fn test_load_signing_keys_initializes_secret_provider_metrics_eagerly() {
        let dir = TempDir::new().unwrap();
        let ks_dir = dir.path().join("keys");
        std::fs::create_dir_all(&ks_dir).unwrap();
        let password_file = write_password_file(&dir);
        let config = base_config(ks_dir, password_file);
        let denylist = DeletionDenylist::empty_at(dir.path().join(".rvc.deleted_keys"));

        let _ = load_signing_keys(&config, &denylist).await.expect("load");

        // A family without a sample is not gathered, so ask the registry for the name.
        let duplicate = secret_provider::SecretProviderMetrics::register(&metrics::REGISTRY)
            .expect_err("the boot registered the families");
        assert!(duplicate.to_string().contains("rvc_secret_provider_keys_loaded"), "{duplicate}");
    }

    /// The scrape serves `metrics::REGISTRY`, so the boot load must report there.
    /// Each boot in one process shares the one registration.
    #[tokio::test]
    async fn test_secret_provider_boot_reports_on_the_served_registry() {
        const SOURCE: &str = "served-boot";
        let dir = TempDir::new().unwrap();
        let config = base_config(dir.path().join("keys"), write_password_file(&dir));

        for keys in [1u8, 2] {
            let entry = |n: u8| {
                (
                    secret_provider::SecretKeyEntry { id: format!("key-{n}"), pubkey_hex: None },
                    Ok(secret_provider::KeyMaterial::raw_key(&[n; 32])),
                )
            };
            let provider = secret_provider::MockSecretProvider {
                name: SOURCE.into(),
                keys: (1..=keys).map(entry).collect(),
                list_error: None,
            };
            add_remote_keys(
                &config,
                &ServiceBuilder::new(config.clone()),
                KeyManager::new(),
                vec![Arc::new(provider)],
                &HashSet::new(),
            )
            .await
            .expect("load the provider keys");

            let served = metrics::REGISTRY.encode().expect("encode");
            let sample =
                format!("rvc_secret_provider_keys_loaded{{source=\"{SOURCE}\"}} {keys}.0\n");
            assert!(served.contains(&sample), "{sample} is not in {served}");
        }
    }

    #[tokio::test]
    async fn test_load_signing_keys_grpc_connect_failure_is_non_fatal() {
        let dir = TempDir::new().unwrap();
        let ks_dir = dir.path().join("keys");
        std::fs::create_dir_all(&ks_dir).unwrap();
        let password_file = write_password_file(&dir);

        let (_reserved, addr) = crate::test_net::closed_port();

        let mut config = base_config(ks_dir, password_file);
        config.grpc_signer.url = Some(format!("http://{addr}"));

        // Plaintext http requires the insecure env gate (Refuse mode).
        // SAFETY: test-only env mutation for the plaintext gRPC gate.
        unsafe {
            std::env::set_var(grpc_signer::REMOTE_SIGNER_INSECURE_ENV_VAR, "true");
        }

        let denylist = DeletionDenylist::empty_at(dir.path().join(".rvc.deleted_keys"));
        let loaded = load_signing_keys(&config, &denylist)
            .await
            .expect("gRPC connect failure must be non-fatal");

        assert!(loaded.grpc_signer.is_none());
        assert_eq!(loaded.validator_count, 0);

        // SAFETY: restore env after test.
        unsafe {
            std::env::remove_var(grpc_signer::REMOTE_SIGNER_INSECURE_ENV_VAR);
        }
    }

    // ── Minimal v2 mock for connect + ListPublicKeys ────────────────────────

    struct MockV2Signer {
        pubkeys: Vec<[u8; 48]>,
    }

    #[tonic::async_trait]
    impl SignerServiceV2 for MockV2Signer {
        async fn list_public_keys(
            &self,
            _request: Request<ListPublicKeysRequest>,
        ) -> Result<Response<ListPublicKeysResponse>, Status> {
            Ok(Response::new(ListPublicKeysResponse {
                pubkeys: self.pubkeys.iter().map(|p| p.to_vec()).collect(),
            }))
        }

        async fn get_status(
            &self,
            _request: Request<GetStatusRequest>,
        ) -> Result<Response<GetStatusResponse>, Status> {
            Ok(Response::new(GetStatusResponse {
                ready: true,
                backend: "rf5-05-mock".into(),
                key_count: self.pubkeys.len() as u32,
            }))
        }

        async fn sign_beacon_block(
            &self,
            _: Request<SignBeaconBlockRequest>,
        ) -> Result<Response<SignResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }
        async fn sign_blinded_beacon_block(
            &self,
            _: Request<SignBlindedBeaconBlockRequest>,
        ) -> Result<Response<SignResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }
        async fn sign_attestation_data(
            &self,
            _: Request<SignAttestationDataRequest>,
        ) -> Result<Response<SignResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }
        async fn sign_aggregate_and_proof(
            &self,
            _: Request<SignAggregateAndProofRequest>,
        ) -> Result<Response<SignResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }
        async fn sign_randao_reveal(
            &self,
            _: Request<SignRandaoRevealRequest>,
        ) -> Result<Response<SignResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }
        async fn sign_sync_committee_message(
            &self,
            _: Request<SignSyncCommitteeMessageRequest>,
        ) -> Result<Response<SignResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }
        async fn sign_selection_proof(
            &self,
            _: Request<grpc_signer::proto::signer_v2::SignSelectionProofRequest>,
        ) -> Result<Response<SignResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }
        async fn sign_electra_aggregate_and_proof(
            &self,
            _: Request<grpc_signer::proto::signer_v2::SignElectraAggregateAndProofRequest>,
        ) -> Result<Response<SignResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }

        async fn sign_sync_aggregator_selection_data(
            &self,
            _: Request<SignSyncAggregatorSelectionDataRequest>,
        ) -> Result<Response<SignResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }
        async fn sign_contribution_and_proof(
            &self,
            _: Request<SignContributionAndProofRequest>,
        ) -> Result<Response<SignResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }
        async fn sign_builder_registration(
            &self,
            _: Request<SignBuilderRegistrationRequest>,
        ) -> Result<Response<SignResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }
        async fn sign_voluntary_exit(
            &self,
            _: Request<SignVoluntaryExitRequest>,
        ) -> Result<Response<SignResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }
        async fn sign_block_header(
            &self,
            _: Request<SignBlockHeaderRequest>,
        ) -> Result<Response<SignResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }
        async fn sign_root(
            &self,
            _: Request<SignRootRequest>,
        ) -> Result<Response<SignResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }
    }

    async fn start_plaintext_mock(
        pubkeys: Vec<[u8; 48]>,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(SignerServiceServerV2::new(MockV2Signer { pubkeys }))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        (addr, handle)
    }

    #[tokio::test]
    async fn test_load_signing_keys_registers_remote_signer_keys_in_composite() {
        let remote_sk = SecretKey::generate();
        let remote_pk = remote_sk.public_key().to_bytes();
        let (addr, _handle) = start_plaintext_mock(vec![remote_pk]).await;

        let dir = TempDir::new().unwrap();
        let ks_dir = dir.path().join("keys");
        std::fs::create_dir_all(&ks_dir).unwrap();
        let password_file = write_password_file(&dir);

        let mut config = base_config(ks_dir, password_file);
        config.grpc_signer.url = Some(format!("http://{addr}"));

        // SAFETY: test-only env mutation for the plaintext gRPC gate.
        unsafe {
            std::env::set_var(grpc_signer::REMOTE_SIGNER_INSECURE_ENV_VAR, "true");
        }

        let denylist = DeletionDenylist::empty_at(dir.path().join(".rvc.deleted_keys"));
        let loaded =
            load_signing_keys(&config, &denylist).await.expect("connect to mock gRPC signer");

        assert!(loaded.grpc_signer.is_some());
        assert!(
            loaded.composite_signer.has_grpc_remote(&remote_pk),
            "remote pubkey must be registered on CompositeSigner"
        );
        assert_eq!(loaded.validator_count, 0, "the keystore folder has no key");
        assert!(loaded.local_pubkeys.is_empty(), "remote keys are not in local_pubkeys");
        assert_eq!(readiness(&loaded).await, [200, 200], "the remote keys are enough");

        // SAFETY: restore env after test.
        unsafe {
            std::env::remove_var(grpc_signer::REMOTE_SIGNER_INSECURE_ENV_VAR);
        }
    }

    // ── Web3Signer keys at startup (`keymanager.remote_signer_url`) ─────────

    /// A Web3Signer mock that lists `keys` on `GET /api/v1/eth2/publicKeys`.
    async fn web3signer_listing(keys: serde_json::Value) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/eth2/publicKeys"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(keys))
            .mount(&server)
            .await;
        server
    }

    fn hex_key(pk: &[u8; 48]) -> String {
        format!("0x{}", hex::encode(pk))
    }

    /// Load keys with `remote_signer_url` set to `url` and the plaintext gate open.
    async fn load_with_web3signer(
        dir: &TempDir,
        url: String,
        local: &[SecretKey],
        denylist: &DeletionDenylist,
    ) -> LoadedKeys {
        let ks_dir = dir.path().join("keys");
        std::fs::create_dir_all(&ks_dir).unwrap();
        for sk in local {
            write_keystore(&ks_dir, sk);
        }
        let mut config = base_config(ks_dir, write_password_file(dir));
        config.keymanager.remote_signer_url = Some(url);
        // SAFETY: test-only env mutation for the plaintext remote-signer gate.
        unsafe {
            std::env::set_var(remote_signer_client::REMOTE_SIGNER_INSECURE_ENV_VAR, "true");
        }
        let loaded = load_signing_keys(&config, denylist).await.expect("load keys");
        // SAFETY: restore env after the load.
        unsafe {
            std::env::remove_var(remote_signer_client::REMOTE_SIGNER_INSECURE_ENV_VAR);
        }
        loaded
    }

    #[tokio::test]
    async fn test_load_signing_keys_loads_the_web3signer_keys_of_remote_signer_url() {
        let a = SecretKey::generate().public_key().to_bytes();
        let b = SecretKey::generate().public_key().to_bytes();
        let server = web3signer_listing(serde_json::json!([hex_key(&a), hex_key(&b)])).await;
        let dir = TempDir::new().unwrap();
        let denylist = DeletionDenylist::empty_at(dir.path().join(".rvc.deleted_keys"));

        let loaded = load_with_web3signer(&dir, server.uri(), &[], &denylist).await;

        for pk in [a, b] {
            assert!(loaded.pubkey_map.read().contains_key(&pk), "listed key is in PubkeyMap");
            assert!(loaded.composite_signer.has_typed_remote(&pk), "signed on the typed path");
            assert!(!loaded.composite_signer.has_local_key(&pk));
        }
        let mut signer_keys = Signer::public_keys(loaded.composite_signer.as_ref());
        signer_keys.sort();
        let mut expected = vec![a, b];
        expected.sort();
        assert_eq!(signer_keys, expected, "the signer holds exactly the listed keys");
        let mut startup_keys = loaded.web3signer_keys.clone();
        startup_keys.sort();
        assert_eq!(startup_keys, expected, "the keymanager gets exactly the loaded keys");
        assert_eq!(loaded.validator_count, 0, "the keystore folder has no key");
        assert!(loaded.local_pubkeys.is_empty(), "Web3Signer keys are not local keys");
        assert_eq!(readiness(&loaded).await, [200, 200], "the Web3Signer keys are enough");
    }

    #[tokio::test]
    async fn test_load_signing_keys_skips_web3signer_entries_that_must_not_sign() {
        let kept = SecretKey::generate().public_key().to_bytes();
        let denied = SecretKey::generate().public_key().to_bytes();
        let local = SecretKey::generate();
        let local_pk = local.public_key().to_bytes();
        let not_a_point = [0xffu8; 48];
        let server = web3signer_listing(serde_json::json!([
            hex_key(&kept),
            hex_key(&kept),
            hex_key(&denied),
            hex_key(&local_pk),
            hex_key(&not_a_point),
            "0x1234",
            "not hex",
        ]))
        .await;
        let dir = TempDir::new().unwrap();
        let denylist_path = dir.path().join(".rvc.deleted_keys");
        std::fs::write(&denylist_path, format!("{}\n", hex_key(&denied))).unwrap();
        let denylist = DeletionDenylist::load(dir.path()).expect("load denylist");

        let loaded = load_with_web3signer(&dir, server.uri(), &[local], &denylist).await;

        assert!(loaded.composite_signer.has_typed_remote(&kept));
        assert!(!loaded.composite_signer.has_remote_key(&denied), "denylisted key not loaded");
        assert!(!loaded.pubkey_map.read().contains_key(&denied));
        assert!(loaded.composite_signer.has_local_key(&local_pk));
        assert!(
            !loaded.composite_signer.has_remote_key(&local_pk),
            "a local key is not loaded again from the Web3Signer"
        );
        assert!(!loaded.composite_signer.has_remote_key(&not_a_point));
        assert!(!loaded.pubkey_map.read().contains_key(&not_a_point));
        let mut signer_keys = Signer::public_keys(loaded.composite_signer.as_ref());
        signer_keys.sort();
        let mut expected = vec![kept, local_pk];
        expected.sort();
        assert_eq!(signer_keys, expected);
        assert_eq!(loaded.pubkey_map.read().len(), 2);
        assert_eq!(loaded.web3signer_keys, vec![kept], "only the loaded key is read-only");
    }

    #[tokio::test]
    async fn test_load_signing_keys_web3signer_listing_failure_is_non_fatal() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/eth2/publicKeys"))
            .respond_with(wiremock::ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let local = SecretKey::generate();
        let local_pk = local.public_key().to_bytes();
        let dir = TempDir::new().unwrap();
        let denylist = DeletionDenylist::empty_at(dir.path().join(".rvc.deleted_keys"));

        let loaded = load_with_web3signer(&dir, server.uri(), &[local], &denylist).await;

        assert_eq!(Signer::public_keys(loaded.composite_signer.as_ref()), vec![local_pk]);
        assert_eq!(loaded.pubkey_map.read().len(), 1, "the local key is still loaded");
        assert!(loaded.web3signer_keys.is_empty());
    }

    #[tokio::test]
    async fn test_load_signing_keys_skips_a_web3signer_key_of_the_grpc_signer() {
        let shared = SecretKey::generate().public_key().to_bytes();
        let (addr, _handle) = start_plaintext_mock(vec![shared]).await;
        let server = web3signer_listing(serde_json::json!([hex_key(&shared)])).await;
        let dir = TempDir::new().unwrap();
        let ks_dir = dir.path().join("keys");
        std::fs::create_dir_all(&ks_dir).unwrap();
        let mut config = base_config(ks_dir, write_password_file(&dir));
        config.grpc_signer.url = Some(format!("http://{addr}"));
        config.keymanager.remote_signer_url = Some(server.uri());
        // SAFETY: test-only env mutation for the plaintext gates.
        unsafe {
            std::env::set_var(remote_signer_client::REMOTE_SIGNER_INSECURE_ENV_VAR, "true");
        }
        let denylist = DeletionDenylist::empty_at(dir.path().join(".rvc.deleted_keys"));

        let loaded = load_signing_keys(&config, &denylist).await.expect("load keys");

        // SAFETY: restore env after the load.
        unsafe {
            std::env::remove_var(remote_signer_client::REMOTE_SIGNER_INSECURE_ENV_VAR);
        }
        assert!(loaded.composite_signer.has_grpc_remote(&shared));
        assert!(!loaded.composite_signer.has_remote_key(&shared), "one backend per key");
    }

    /// Paused time: boot does not wait longer than the list timeout for a
    /// Web3Signer that does not answer.
    #[tokio::test(start_paused = true)]
    async fn test_load_signing_keys_does_not_wait_for_a_silent_web3signer() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/eth2/publicKeys"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!([]))
                    .set_delay(std::time::Duration::from_secs(3600)),
            )
            .mount(&server)
            .await;
        let dir = TempDir::new().unwrap();
        let denylist = DeletionDenylist::empty_at(dir.path().join(".rvc.deleted_keys"));

        let loaded = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            load_with_web3signer(&dir, server.uri(), &[], &denylist),
        )
        .await
        .expect("boot gives up on the Web3Signer list at its timeout");

        assert!(loaded.web3signer_keys.is_empty());
        assert!(loaded.pubkey_map.read().is_empty());
    }

    #[test]
    fn test_parse_listed_pubkey_accepts_only_48_byte_hex() {
        let pk = [0x5au8; 48];
        assert_eq!(parse_listed_pubkey(&hex_key(&pk)), Some(pk));
        assert_eq!(parse_listed_pubkey(&hex::encode(pk)), Some(pk));
        assert_eq!(parse_listed_pubkey(&format!("0x{}", hex::encode([0x5au8; 47]))), None);
        assert_eq!(parse_listed_pubkey(&format!("0x{}", hex::encode([0x5au8; 49]))), None);
        assert_eq!(parse_listed_pubkey("0xzz"), None);
    }
}
