//! Slashing-protection gate and DB open for the signer server.
//!
//! Extracted from `server::run` so the two-factor insecure gate, SEC-3
//! fail-closed policy, and TOCTOU re-check are unit-testable without
//! binding listeners.

use std::sync::Arc;

use tracing::{error, info, warn};

use crate::config::ResolvedConfig;
use crate::error::ServerError;
use crate::slashing;

/// Open the signer slashing-protection database (or disable it under both
/// insecure conditions).
///
/// Preserves:
/// - two-condition insecure gate (`--disable-slashing-protection` **and**
///   `RVC_ALLOW_INSECURE=true`);
/// - SEC-3 fail-closed on missing path without `--init-slashing-db`;
/// - always-reject on 0-byte / corrupt header;
/// - TOCTOU re-check if the path vanished mid-startup.
///
/// The database reports on `metrics`.
pub(crate) fn open_slashing_db(
    resolved: &ResolvedConfig,
    metrics: &::slashing::SlashingMetrics,
) -> Result<Option<Arc<::slashing::SlashingDb>>, ServerError> {
    // ── Slashing protection gate (OQ-A4 binding decision) ────────────────────
    //
    // rvc-signer refuses to start without a SlashingDb unless:
    //   (a) --disable-slashing-protection is on the CLI, AND
    //   (b) RVC_ALLOW_INSECURE=true is set in the environment.
    //
    // Both checks are required so a stray env-var leak cannot silently disable
    // slashing protection.
    let data_dir = resolved.data_dir.as_deref().or_else(|| resolved.keystore_dir.parent());

    let slashing_cfg = slashing::SlashingDbConfig::from_env(
        data_dir,
        resolved.disable_slashing_protection,
        resolved.gloas_fork_epoch,
    );
    slashing_cfg.validate().map_err(|e| {
        error!(error = %e, "slashing protection configuration error");
        ServerError::slashing_db(e)
    })?;

    let slashing_db_opt: Option<Arc<::slashing::SlashingDb>> =
        if slashing_cfg.mode == slashing::SlashingProtectionMode::DisabledBothFlags {
            None
        } else if let Some(ref db_path) = slashing_cfg.db_path {
            info!(path = %db_path.display(), "Opening slashing protection database");
            // SEC-3: fail closed on missing path without --init-slashing-db; 0-byte /
            // corrupt header is always rejected inside open_with_create_info.
            if db_path.exists() {
                let meta = std::fs::metadata(db_path).map_err(|e| {
                    ServerError::slashing_db(format!(
                        "failed to stat slashing DB at {}: {}",
                        db_path.display(),
                        e
                    ))
                })?;
                if meta.len() == 0 {
                    return Err(ServerError::slashing_db(format!(
                        "slashing protection database at {} is empty (0-byte). \
                     This is corruption, not a fresh init — restore from backup. \
                     --init-slashing-db cannot override this.",
                        db_path.display()
                    )));
                }
            } else if !resolved.init_slashing_db {
                return Err(ServerError::slashing_db(format!(
                    "slashing protection database does not exist at {}. \
                 Refusing to create a fresh empty DB (would sign with zero history). \
                 For a genuine new deployment, pass --init-slashing-db. \
                 If this path should hold existing history, restore the DB from backup.",
                    db_path.display()
                )));
            } else {
                error!(
                    path = %db_path.display(),
                    "CREATING A NEW EMPTY SIGNER SLASHING PROTECTION DATABASE. \
                     This DB has ZERO signing history. If this signer was previously \
                     active, signing with a fresh DB can DOUBLE-SIGN and get validators \
                     SLASHED. Only proceed for a genuine first-time deployment. \
                     Opt-in was granted via --init-slashing-db."
                );
            }

            let (db, created_fresh) =
                ::slashing::SlashingDb::open_with_create_info(db_path, metrics.clone()).map_err(
                    |e| {
                        ServerError::slashing_db(format!(
                            "failed to open slashing DB at {}: {}",
                            db_path.display(),
                            e
                        ))
                    },
                )?;
            // TOCTOU close: refuse accidental create if path vanished mid-startup.
            if created_fresh && !resolved.init_slashing_db {
                drop(db);
                let _ = std::fs::remove_file(db_path);
                return Err(ServerError::slashing_db(format!(
                    "slashing protection database was created at {} without \
                 --init-slashing-db (possible TOCTOU / missing volume). \
                 Refusing to sign with zero history. Restore from backup or \
                 re-run with --init-slashing-db for a genuine first deploy.",
                    db_path.display()
                )));
            }
            pin_chain(&db, resolved.genesis_validators_root.as_ref()).map_err(|e| {
                ServerError::slashing_db(format!(
                    "slashing DB at {} cannot be used for the configured chain: {e}",
                    db_path.display()
                ))
            })?;
            db.set_gloas_fork_epoch(slashing_cfg.gloas_fork_epoch);
            db.set_group_commit(
                ::slashing::GroupCommitConfig::try_from_knobs(
                    resolved.group_commit_batch_size,
                    resolved.group_commit_wait_to_fill_ms,
                )
                .map_err(|e| ServerError::slashing_db(e.to_string()))?,
            );
            Some(Arc::new(db))
        } else {
            None
        };

    Ok(slashing_db_opt)
}

/// Pin the database to the chain that the operator named. A request never pins it.
fn pin_chain(
    db: &::slashing::SlashingDb,
    root: Option<&eth_types::Root>,
) -> Result<(), Box<dyn std::error::Error>> {
    match root {
        Some(root) => db.pin_genesis_validators_root(root)?,
        None => {
            // #1330: a testnet DB needs the network for its Gloas epoch.
            if let Some(name) = testnet_of_db(db)? {
                return Err(crate::config::unset_network_error(name).into());
            }
            if db.genesis_validators_root()?.is_none() {
                warn!(
                    "No chain is configured, so this signer accepts requests for every chain. \
                     Set --genesis-validators-root or --network."
                );
            }
        }
    }
    Ok(())
}

/// The named testnet of the pinned root or, without one, of a record.
fn testnet_of_db(
    db: &::slashing::SlashingDb,
) -> Result<Option<&'static str>, ::slashing::SlashingError> {
    if let Some(stored) = db.genesis_validators_root()? {
        return Ok(eth_types::canonical::gvr_hex::parse_gvr_hex(&stored)
            .ok()
            .and_then(|root| crate::config::named_testnet_of_root(&root)));
    }
    for preset in crate::config::named_testnets() {
        if db.records_hold_genesis_validators_root(&preset.genesis_validators_root)? {
            return Ok(Some(preset.name));
        }
    }
    Ok(None)
}

#[cfg(test)]
// RF1-12: unit tests may mutate env via unsafe set_var/remove_var.
#[allow(unsafe_code)]
mod tests {
    use super::*;
    use crate::config::{Backend, HttpTlsMode, ResolvedConfig};
    use crate::metrics::UnservedMetrics;
    use crate::server::env_lock;
    use tempfile::TempDir;

    /// [`super::open_slashing_db`] with handles of its own.
    fn open_slashing_db(
        resolved: &ResolvedConfig,
    ) -> Result<Option<Arc<::slashing::SlashingDb>>, ServerError> {
        super::open_slashing_db(
            resolved,
            &UnservedMetrics::new().expect("one set of families").slashing,
        )
    }

    fn base_resolved(tmp: &TempDir) -> ResolvedConfig {
        let keystore_dir = tmp.path().join("keystores");
        std::fs::create_dir_all(&keystore_dir).unwrap();
        let data_dir = tmp.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();

        ResolvedConfig {
            listen_address: "127.0.0.1:0".to_string(),
            keystore_dir,
            password_file: None,
            backend: Backend::Basic,
            dry_run: false,
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            reload_interval_secs: 0,
            enable_hot_reload: false,
            dvt_peers: vec![],
            dvt_threshold: None,
            dvt_index: None,
            dvt_timeout_ms: 2000,
            dvt_allowed_duties: Default::default(),
            http_enabled: false,
            http_listen_address: "127.0.0.1:9000".to_string(),
            http_tls_mode: HttpTlsMode::Mtls,
            http_tls_cert: None,
            http_tls_key: None,
            http_tls_ca_cert: None,
            genesis_fork_version: eth_types::NetworkPreset::mainnet().genesis_fork_version,
            genesis_validators_root: None,
            insecure: true,
            data_dir: Some(data_dir),
            disable_slashing_protection: false,
            init_slashing_db: false,
            group_commit_batch_size: None,
            group_commit_wait_to_fill_ms: None,
            gloas_fork_epoch: u64::MAX,
            metrics_address: "127.0.0.1:0".to_string(),
            enable_log_reload: false,
            allowed_client_cns: None,
            #[cfg(feature = "dvt")]
            dvt_allowed_peers: None,
        }
    }

    /// Insecure gate requires **both** CLI flag and `RVC_ALLOW_INSECURE=true`.
    #[test]
    fn test_open_slashing_db_refuses_without_both_insecure_conditions() {
        let _g = env_lock();
        let prev = std::env::var("RVC_ALLOW_INSECURE").ok();

        let tmp = TempDir::new().unwrap();

        // (1) CLI flag alone — env unset/false → refuse.
        unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") };
        let mut resolved = base_resolved(&tmp);
        resolved.disable_slashing_protection = true;
        let err = match open_slashing_db(&resolved) {
            Err(e) => e,
            Ok(_) => panic!("CLI-only disable must refuse"),
        };
        assert!(matches!(err, ServerError::SlashingDb(_)), "expected SlashingDb, got {err:?}");
        let msg = err.to_string();
        assert!(
            msg.contains("RVC_ALLOW_INSECURE") || msg.contains("insecure"),
            "message should mention missing env: {msg}"
        );

        // (2) Env alone without CLI flag → still Required mode; missing DB fails closed.
        unsafe { std::env::set_var("RVC_ALLOW_INSECURE", "true") };
        let mut resolved = base_resolved(&tmp);
        resolved.disable_slashing_protection = false;
        resolved.init_slashing_db = false;
        let err = match open_slashing_db(&resolved) {
            Err(e) => e,
            Ok(_) => panic!("env-only must not disable protection"),
        };
        assert!(matches!(err, ServerError::SlashingDb(_)), "expected SlashingDb, got {err:?}");
        let msg = err.to_string();
        assert!(
            msg.contains("does not exist") || msg.contains("slashing"),
            "expected missing-DB fail-closed: {msg}"
        );

        // (3) Both conditions → disabled (Ok(None)).
        let mut resolved = base_resolved(&tmp);
        resolved.disable_slashing_protection = true;
        let out = open_slashing_db(&resolved).expect("both flags should disable protection");
        assert!(out.is_none(), "disabled mode must not open a DB");

        match prev {
            Some(v) => unsafe { std::env::set_var("RVC_ALLOW_INSECURE", v) },
            None => unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") },
        }
    }

    #[test]
    fn test_open_slashing_db_fails_closed_on_missing_path() {
        let _g = env_lock();
        let prev = std::env::var("RVC_ALLOW_INSECURE").ok();
        // Ensure we are not in the dual-flag disable path.
        unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") };

        let tmp = TempDir::new().unwrap();
        let mut resolved = base_resolved(&tmp);
        resolved.init_slashing_db = false;
        assert!(!resolved.data_dir.as_ref().unwrap().join("signer-slashing.db").exists());

        let err = match open_slashing_db(&resolved) {
            Err(e) => e,
            Ok(_) => panic!("missing DB without init must fail"),
        };
        assert!(matches!(err, ServerError::SlashingDb(_)), "expected SlashingDb, got {err:?}");
        let msg = err.to_string();
        assert!(
            msg.contains("does not exist") || msg.contains("--init-slashing-db"),
            "message should mention missing path / init flag: {msg}"
        );

        match prev {
            Some(v) => unsafe { std::env::set_var("RVC_ALLOW_INSECURE", v) },
            None => unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") },
        }
    }

    #[test]
    fn test_open_slashing_db_rejects_corrupt_header_even_with_init_flag() {
        let _g = env_lock();
        let prev = std::env::var("RVC_ALLOW_INSECURE").ok();
        unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") };

        let tmp = TempDir::new().unwrap();
        let mut resolved = base_resolved(&tmp);
        resolved.init_slashing_db = true; // must not override corruption

        let db_path = resolved.data_dir.as_ref().unwrap().join("signer-slashing.db");
        // Non-empty, non-SQLite header → corrupt (distinct from 0-byte path).
        std::fs::write(&db_path, b"not-a-sqlite-database-header!!").unwrap();

        let err = match open_slashing_db(&resolved) {
            Err(e) => e,
            Ok(_) => panic!("corrupt header must fail"),
        };
        assert!(matches!(err, ServerError::SlashingDb(_)), "expected SlashingDb, got {err:?}");
        let msg = err.to_string();
        assert!(
            msg.contains("corrupt")
                || msg.contains("failed to open")
                || msg.contains("empty")
                || msg.contains("header"),
            "message should indicate corruption: {msg}"
        );

        // 0-byte is also always rejected even with init.
        std::fs::write(&db_path, b"").unwrap();
        let err = match open_slashing_db(&resolved) {
            Err(e) => e,
            Ok(_) => panic!("0-byte must fail"),
        };
        assert!(matches!(err, ServerError::SlashingDb(_)), "expected SlashingDb, got {err:?}");
        let msg = err.to_string();
        assert!(
            msg.contains("0-byte") || msg.contains("empty") || msg.contains("corrupt"),
            "message should mention empty/0-byte: {msg}"
        );

        match prev {
            Some(v) => unsafe { std::env::set_var("RVC_ALLOW_INSECURE", v) },
            None => unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") },
        }
    }

    #[test]
    fn test_open_slashing_db_creates_with_init_flag() {
        let _g = env_lock();
        let prev = std::env::var("RVC_ALLOW_INSECURE").ok();
        unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") };

        let tmp = TempDir::new().unwrap();
        let mut resolved = base_resolved(&tmp);
        resolved.init_slashing_db = true;

        let metrics = UnservedMetrics::new().expect("one set of families").slashing;
        let db = super::open_slashing_db(&resolved, &metrics)
            .expect("init should create fresh DB")
            .expect("protection required");
        db.reserve_block(&"ab".repeat(48), 1, None, &[0x22; 32]).expect("reserve");
        assert_eq!(metrics.group_commit_batch_size.get_sample_count(), 1);
        assert!(resolved.data_dir.as_ref().unwrap().join("signer-slashing.db").exists());

        match prev {
            Some(v) => unsafe { std::env::set_var("RVC_ALLOW_INSECURE", v) },
            None => unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") },
        }
    }

    #[test]
    fn test_no_configured_chain_logs_only_a_warning() {
        use std::sync::Mutex;
        use tracing_subscriber::layer::{Context, SubscriberExt};

        struct Levels(Arc<Mutex<Vec<tracing::Level>>>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Levels {
            fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
                self.0.lock().unwrap().push(*event.metadata().level());
            }
        }

        let db = ::slashing::SlashingDb::open_in_memory().unwrap();
        let levels = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(Levels(Arc::clone(&levels)));
        tracing::subscriber::with_default(subscriber, || pin_chain(&db, None)).unwrap();

        assert_eq!(*levels.lock().unwrap(), [tracing::Level::WARN]);
    }

    #[test]
    fn test_open_slashing_db_accepts_only_the_configured_chain() {
        let _g = env_lock();
        let prev = std::env::var("RVC_ALLOW_INSECURE").ok();
        unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") };

        const CHAIN: [u8; 32] = [0x11; 32];
        const OTHER: [u8; 32] = [0x22; 32];
        let tmp = TempDir::new().unwrap();
        let open = |root| {
            let mut resolved = base_resolved(&tmp);
            resolved.init_slashing_db = true;
            resolved.genesis_validators_root = root;
            open_slashing_db(&resolved).map(|db| db.expect("protection required"))
        };

        // No configured chain: the database starts, and a request does not pin it.
        let db = open(None).expect("a database without a root starts");
        db.check_and_record_attestation("0xpk", 1, 2, None, &CHAIN).expect("first request");
        assert_eq!(db.genesis_validators_root().unwrap(), None);
        drop(db);

        assert!(open(Some(OTHER)).is_err(), "the records belong to another chain");

        let db = open(Some(CHAIN)).expect("an old database gets its root");
        let err = db.check_and_record_attestation("0xpk", 2, 3, None, &OTHER).unwrap_err();
        assert!(matches!(err, ::slashing::SlashingError::GenesisRootMismatch { .. }), "{err}");
        drop(db);

        assert!(open(Some(OTHER)).is_err(), "the database has another root");

        let db = open(None).expect("the stored root is enough");
        assert!(db.check_chain(&OTHER).is_err());
        db.check_chain(&CHAIN).expect("the stored chain");

        match prev {
            Some(v) => unsafe { std::env::set_var("RVC_ALLOW_INSECURE", v) },
            None => unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") },
        }
    }

    /// #1330: a Hoodi or Sepolia signer without `[fork_schedule]` uses the
    /// Gloas epoch of the network preset for the None==None rule.
    #[test]
    fn test_open_slashing_db_gloas_epoch_of_the_network_preset() {
        let _g = env_lock();
        let prev = std::env::var("RVC_ALLOW_INSECURE").ok();
        unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") };

        for (network, gloas_epoch) in [("hoodi", 143_616), ("sepolia", 353_024)] {
            let tmp = TempDir::new().unwrap();
            let keystore_dir = tmp.path().join("keystores");
            std::fs::create_dir_all(&keystore_dir).unwrap();
            let data_dir = tmp.path().join("data");
            std::fs::create_dir_all(&data_dir).unwrap();
            let cfg_path = tmp.path().join("signer.toml");
            std::fs::write(
                &cfg_path,
                format!(
                    "[signer]\nkeystore_dir = \"{}\"\nnetwork = \"{network}\"\n",
                    keystore_dir.display()
                ),
            )
            .unwrap();
            let file_cfg = crate::config::load_config(&cfg_path).expect("load signer.toml");
            let cli = crate::config::ServeArgs {
                keystore_dir: Some(keystore_dir),
                data_dir: Some(data_dir),
                init_slashing_db: true,
                insecure: true,
                ..Default::default()
            };
            let resolved = crate::config::merge_with_cli(file_cfg, &cli).expect("merge");
            let gvr = resolved.genesis_validators_root.expect("the preset root");
            let db = open_slashing_db(&resolved)
                .expect("init should create fresh DB")
                .expect("protection required");

            let source = gloas_epoch - 10;
            for target in [gloas_epoch - 1, gloas_epoch] {
                db.check_and_record_attestation("0xpk", source, target, None, &gvr)
                    .expect("first attestation");
            }
            db.check_and_record_attestation("0xpk", source, gloas_epoch - 1, None, &gvr)
                .unwrap_or_else(|e| panic!("{network}: before Gloas, None==None re-signs: {e}"));
            let err = db
                .check_and_record_attestation("0xpk", source, gloas_epoch, None, &gvr)
                .expect_err("from the preset Gloas epoch, None==None is a double vote");
            assert!(err.to_string().contains("double vote"), "{network}: {err}");
        }

        match prev {
            Some(v) => unsafe { std::env::set_var("RVC_ALLOW_INSECURE", v) },
            None => unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") },
        }
    }

    /// #1330: a DB that holds the root of a named testnet, opened without
    /// `network` and without a root, stops the start.
    #[test]
    fn test_open_slashing_db_testnet_chain_without_network_refuses() {
        let _g = env_lock();
        let prev = std::env::var("RVC_ALLOW_INSECURE").ok();
        unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") };

        for (network, refused) in [("hoodi", true), ("sepolia", true), ("mainnet", false)] {
            let tmp = TempDir::new().unwrap();
            let first = ResolvedConfig {
                genesis_validators_root: Some(
                    eth_types::network_from_name(network).unwrap().genesis_validators_root,
                ),
                init_slashing_db: true,
                ..base_resolved(&tmp)
            };
            drop(open_slashing_db(&first).expect("pin the chain"));

            let again = ResolvedConfig { genesis_validators_root: None, ..base_resolved(&tmp) };
            match open_slashing_db(&again) {
                Err(e) if refused => {
                    let msg = e.to_string();
                    assert!(
                        msg.contains(&format!("{network} root"))
                            && msg.contains(&format!("network = \"{network}\"")),
                        "{network}: {msg}"
                    );
                }
                Ok(Some(_)) if !refused => {}
                other => panic!("{network}: {:?}", other.map(|db| db.is_some())),
            }
        }

        match prev {
            Some(v) => unsafe { std::env::set_var("RVC_ALLOW_INSECURE", v) },
            None => unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") },
        }
    }

    /// #1330 review: a DB that was never pinned, with records of a named
    /// testnet, opened without `network` and without a root, stops the start.
    #[test]
    fn test_open_slashing_db_testnet_records_without_network_refuses() {
        let _g = env_lock();
        let prev = std::env::var("RVC_ALLOW_INSECURE").ok();
        unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") };

        let custom: eth_types::Root = [0xab; 32];
        let hoodi = eth_types::NetworkPreset::hoodi().genesis_validators_root;
        let sepolia = eth_types::NetworkPreset::sepolia().genesis_validators_root;
        let mainnet = eth_types::NetworkPreset::mainnet().genesis_validators_root;
        for (records, refused) in [
            (vec![hoodi], Some("hoodi")),
            (vec![custom, sepolia], Some("sepolia")),
            (vec![mainnet, custom], None),
        ] {
            let tmp = TempDir::new().unwrap();
            let first = ResolvedConfig { init_slashing_db: true, ..base_resolved(&tmp) };
            let db = open_slashing_db(&first).expect("open").expect("protection required");
            for (target, root) in (1..).zip(&records) {
                db.check_and_record_attestation("0xpk", 0, target, None, root).unwrap();
            }
            assert_eq!(db.genesis_validators_root().unwrap(), None, "a request does not pin");
            drop(db);

            match (open_slashing_db(&base_resolved(&tmp)), refused) {
                (Err(e), Some(network)) => {
                    let msg = e.to_string();
                    assert!(
                        msg.contains(&format!("{network} root"))
                            && msg.contains(&format!("network = \"{network}\"")),
                        "{network}: {msg}"
                    );
                }
                (Ok(Some(_)), None) => {}
                (other, _) => panic!("{refused:?}: {:?}", other.map(|db| db.is_some())),
            }
        }

        match prev {
            Some(v) => unsafe { std::env::set_var("RVC_ALLOW_INSECURE", v) },
            None => unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") },
        }
    }

    #[test]
    fn test_open_slashing_db_fork_schedule_gloas_epoch_rejects_null_root_double_vote() {
        let _g = env_lock();
        let prev = std::env::var("RVC_ALLOW_INSECURE").ok();
        unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") };

        let tmp = TempDir::new().unwrap();
        let keystore_dir = tmp.path().join("keystores");
        std::fs::create_dir_all(&keystore_dir).unwrap();
        let data_dir = tmp.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();

        // Operator surface is `[fork_schedule]`, the same table the VC reads.
        // `[signer] gloas_fork_epoch` must not exist and is not set here.
        let cfg_path = tmp.path().join("signer.toml");
        std::fs::write(
            &cfg_path,
            format!(
                "[signer]\nkeystore_dir = \"{}\"\n\n[fork_schedule]\ngloas_fork_epoch = 100\n",
                keystore_dir.display()
            ),
        )
        .unwrap();
        let file_cfg = crate::config::load_config(&cfg_path).expect("load signer.toml");
        assert_eq!(file_cfg.fork_schedule.gloas_fork_epoch, Some(100));

        let cli = crate::config::ServeArgs {
            keystore_dir: Some(keystore_dir),
            data_dir: Some(data_dir),
            init_slashing_db: true,
            insecure: true,
            ..Default::default()
        };
        let resolved = crate::config::merge_with_cli(file_cfg, &cli).expect("merge");
        assert_eq!(resolved.gloas_fork_epoch, 100);

        let db = open_slashing_db(&resolved)
            .expect("init should create fresh DB")
            .expect("protection required");
        const GVR: [u8; 32] = [0u8; 32];
        db.check_and_record_attestation("0xpk", 99, 100, None, &GVR)
            .expect("first Gloas attestation");
        let err = db
            .check_and_record_attestation("0xpk", 99, 100, None, &GVR)
            .expect_err("fork_schedule alone must not leave the remote-signer DB lenient");
        assert!(err.to_string().contains("double vote"), "expected double vote, got: {err}");

        match prev {
            Some(v) => unsafe { std::env::set_var("RVC_ALLOW_INSECURE", v) },
            None => unsafe { std::env::remove_var("RVC_ALLOW_INSECURE") },
        }
    }
}
