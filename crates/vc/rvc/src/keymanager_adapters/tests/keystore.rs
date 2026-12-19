use super::*;

// --- KeystoreManagerAdapter tests ---

#[test]
fn test_keystore_manager_adapter_empty_list() {
    let dir = TempDir::new().unwrap();
    let (adapter, _, _) =
        test_keystore_adapter(dir.path().to_path_buf(), create_empty_composite_signer());
    assert!(adapter.list_keys().is_empty());
}

#[test]
fn test_keystore_manager_adapter_has_key_false() {
    let dir = TempDir::new().unwrap();
    let (adapter, _, _) =
        test_keystore_adapter(dir.path().to_path_buf(), create_empty_composite_signer());
    assert!(!adapter.has_key(&test_pubkey(1)));
}

#[test]
fn test_keystore_manager_adapter_delete_nonexistent() {
    let dir = TempDir::new().unwrap();
    let (adapter, _, _) =
        test_keystore_adapter(dir.path().to_path_buf(), create_empty_composite_signer());
    assert!(!adapter.delete_keystore(&test_pubkey(1)).unwrap());
}

#[test]
fn delete_refuses_a_local_key_absent_from_the_armed_export() {
    let composite = create_empty_composite_signer();
    let dir = TempDir::new().unwrap();
    let (adapter, _, _) = test_keystore_adapter(dir.path().to_path_buf(), Arc::clone(&composite));
    let secret = SecretKey::generate();
    let pk = secret.public_key().to_bytes();
    let members = adapter.membership_for_delete(&[pk]);
    composite.add_local_key(secret);
    let other_request = adapter.membership_for_delete(&[pk]);
    let err = adapter.delete_exported_keystore(&pk, &members).expect_err("outside the export");
    assert!(matches!(err, keymanager_api::traits::DeleteKeystoreError::NotInThisExport));
    assert!(adapter.has_key(&pk), "admitted key is not removed");
    assert!(adapter.delete_exported_keystore(&pk, &other_request).unwrap());
    assert!(!adapter.has_key(&pk));
}

#[test]
fn test_keystore_manager_adapter_import_invalid_json() {
    let dir = TempDir::new().unwrap();
    let (adapter, _, _) =
        test_keystore_adapter(dir.path().to_path_buf(), create_empty_composite_signer());
    let result = block_on(adapter.import_keystore("not valid json", "password"));
    assert!(matches!(result, Err(ImportKeystoreError::InvalidKeystore(_))));
}

// --- Keystore import with real secret key ---

#[test]
fn test_keystore_manager_tracks_imported_key_in_composite_signer() {
    let composite = create_empty_composite_signer();
    let dir = TempDir::new().unwrap();
    let (adapter, _, _) = test_keystore_adapter(dir.path().to_path_buf(), composite.clone());

    let sk = SecretKey::generate();
    let pk_bytes = sk.public_key().to_bytes();

    // Manually add key (simulating what would happen with a real keystore)
    composite.add_local_key(sk);
    adapter.tracked_keys.lock().push(pk_bytes);

    assert!(adapter.has_key(&pk_bytes));
    assert!(composite.public_keys().contains(&pk_bytes));

    // Delete
    let deleted = adapter.delete_keystore(&pk_bytes).unwrap();
    assert!(deleted);
    assert!(!adapter.has_key(&pk_bytes));
    assert!(!composite.public_keys().contains(&pk_bytes));
}

/// A failed admission must not leave a boot-loadable keystore or sidecar.
#[test]
fn failed_admit_leaves_no_keystore_json() {
    use secrecy::SecretString;

    let composite = create_empty_composite_signer();
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, pubkey_map, _rx) =
        test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));

    let validators_dir = TempDir::new().unwrap();
    let parent = validators_dir.path().join("gone");
    std::fs::create_dir(&parent).unwrap();
    let path = parent.join("validators.toml");
    std::fs::write(
        &path,
        "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n",
    )
    .unwrap();
    let store = Arc::new(ValidatorStore::load_from_config(&path).unwrap());
    std::fs::remove_dir_all(&parent).unwrap();

    let (tx, _rx2) = watch::channel(0u64);
    let denylist = Arc::new(crate::deletion_denylist::DeletionDenylist::empty_at(
        keystore_dir.path().join(".rvc.deleted_keys"),
    ));
    let admissions = Arc::new(crate::key_admission::KeyAdmissionService::new(
        pubkey_map,
        tx,
        Arc::clone(&composite),
        store,
        denylist,
        None,
        Arc::new(MonotonicEpochClock::new(0, 12_000)),
    ));
    let adapter = adapter.with_admission_service(admissions);

    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let password = "testpass";
    let keystore = Keystore::encrypt(
        &sk,
        password.as_bytes(),
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    let json = keystore.to_json().expect("json");
    let err = block_on(adapter.import_keystore(&json, password));
    assert!(err.is_err(), "import must fail when the validators file cannot be written");

    let names: Vec<String> = std::fs::read_dir(keystore_dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json") || n.contains("import_meta"))
        .collect();
    assert!(
        names.is_empty(),
        "failed import must not leave a keystore or sidecar, found {names:?}"
    );

    let mut passwords = std::collections::HashMap::new();
    passwords.insert("*".to_string(), SecretString::from(password.to_string()));
    match crypto::KeyManager::load_from_directory(keystore_dir.path(), &passwords) {
        Ok(km) => assert!(!km.contains(&pk), "boot must not load a key whose import failed"),
        Err(crypto::KeyManagerError::NoKeystoreFiles) => {}
        Err(e) => panic!("boot load failed unexpectedly: {e}"),
    }
}

/// A duplicate import must not leave a boot-loadable `0x<pk>.json`.
#[test]
fn duplicate_import_leaves_no_boot_loadable_keystore() {
    use secrecy::SecretString;

    let composite = create_empty_composite_signer();
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, pubkey_map, _rx) =
        test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));

    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    // In the map, but not a local signer key. The pre-rename map check reports
    // duplicate before the staged partials are published.
    pubkey_map.write().insert(pk, sk.public_key().clone());

    let password = "testpass";
    let keystore = Keystore::encrypt(
        &sk,
        password.as_bytes(),
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    let json = keystore.to_json().expect("json");
    let err = block_on(adapter.import_keystore(&json, password)).expect_err("duplicate");
    assert!(
        matches!(err, ImportKeystoreError::Duplicate),
        "duplicate import must be reported as duplicate, got {err:?}"
    );

    let live_json: Vec<String> = std::fs::read_dir(keystore_dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json") && !n.ends_with(".partial") && !n.contains("import_meta"))
        .collect();
    assert!(
        live_json.is_empty(),
        "a duplicate import must not leave a live keystore json, found {live_json:?}"
    );

    let mut passwords = std::collections::HashMap::new();
    passwords.insert("*".to_string(), SecretString::from(password.to_string()));
    match crypto::KeyManager::load_from_directory(keystore_dir.path(), &passwords) {
        Ok(km) => assert!(!km.contains(&pk), "boot must not load a duplicate import"),
        Err(crypto::KeyManagerError::NoKeystoreFiles) => {}
        Err(e) => panic!("boot load failed unexpectedly: {e}"),
    }
}

/// The final `*.json` is durable before admit publishes the signer.
#[test]
fn keystore_files_are_durable_before_the_signer_is_live() {
    let composite = create_empty_composite_signer();
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, pubkey_map, _rx) =
        test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));
    let validators_dir = TempDir::new().unwrap();
    let path = validators_dir.path().join("validators.toml");
    std::fs::write(
        &path,
        "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n",
    )
    .unwrap();
    let store = Arc::new(ValidatorStore::load_from_config(&path).unwrap());
    let (tx, _rx2) = watch::channel(0u64);
    let denylist = Arc::new(crate::deletion_denylist::DeletionDenylist::empty_at(
        keystore_dir.path().join(".rvc.deleted_keys"),
    ));
    let admissions = Arc::new(crate::key_admission::KeyAdmissionService::new(
        pubkey_map,
        tx,
        Arc::clone(&composite),
        store,
        denylist,
        None,
        Arc::new(MonotonicEpochClock::new(0, 12_000)),
    ));
    let adapter = adapter.with_admission_service(admissions);

    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let final_json = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    let saw_file = Arc::new(AtomicBool::new(false));
    let saw_signer = Arc::new(AtomicBool::new(false));
    let flag_file = Arc::clone(&saw_file);
    let flag_signer = Arc::clone(&saw_signer);
    let composite_hook = Arc::clone(&composite);
    adapter.set_before_admit_hook(Arc::new(move || {
        flag_file.store(final_json.exists(), std::sync::atomic::Ordering::SeqCst);
        flag_signer.store(composite_hook.has_local_key(&pk), std::sync::atomic::Ordering::SeqCst);
    }));

    let password = "testpass";
    let keystore = Keystore::encrypt(
        &sk,
        password.as_bytes(),
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    let json = keystore.to_json().expect("json");
    block_on(adapter.import_keystore(&json, password)).expect("import");
    assert!(
        saw_file.load(std::sync::atomic::Ordering::SeqCst),
        "the keystore json must be durable before admit publishes the signer"
    );
    assert!(
        !saw_signer.load(std::sync::atomic::Ordering::SeqCst),
        "the signer must not hold the key before the keystore commit"
    );
}

/// A crash at `before_admit` must not leave a boot-visible keystore over an enabled row.
#[test]
fn windowed_import_keeps_the_keystore_partial_until_the_hold_is_durable() {
    let composite = create_empty_composite_signer();
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, pubkey_map, _rx) =
        test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));
    let validators_dir = TempDir::new().unwrap();
    let path = validators_dir.path().join("validators.toml");
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let pk_hex = pubkey_hex(pk);
    std::fs::write(
        &path,
        format!(
            "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n\n[[validators]]\npubkey = \"{pk_hex}\"\nenabled = true\n"
        ),
    )
    .unwrap();
    let store = Arc::new(ValidatorStore::load_from_config(&path).unwrap());
    let (tx, _rx2) = watch::channel(0u64);
    let denylist = Arc::new(crate::deletion_denylist::DeletionDenylist::empty_at(
        keystore_dir.path().join(".rvc.deleted_keys"),
    ));
    let admissions = Arc::new(crate::key_admission::KeyAdmissionService::new(
        pubkey_map,
        tx,
        Arc::clone(&composite),
        Arc::clone(&store),
        denylist,
        None,
        Arc::new(MonotonicEpochClock::new(0, 12_000)),
    ));
    let adapter = adapter.with_admission_service(admissions);
    adapter.set_doppelganger_window(std::time::Duration::from_secs(30));

    let final_json = keystore_dir.path().join(format!("{pk_hex}.json"));
    let partial = keystore_dir.path().join(format!("{pk_hex}.json.partial"));
    let path_hook = path.clone();
    let saw = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_hook = std::sync::Arc::clone(&saw);
    adapter.set_before_admit_hook(std::sync::Arc::new(move || {
        let json_live = final_json.exists();
        let partial_live = partial.exists();
        let disk = ValidatorStore::load_from_config(&path_hook).expect("reload");
        let held = !disk.is_signing_enabled(&pk)
            && disk.get_config(&pk).and_then(|cfg| cfg.doppelganger_hold_until).is_some();
        saw_hook.store(!json_live && partial_live && held, std::sync::atomic::Ordering::SeqCst);
    }));

    let password = "testpass";
    let keystore = Keystore::encrypt(
        &sk,
        password.as_bytes(),
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    let json = keystore.to_json().expect("json");
    block_on(adapter.import_keystore(&json, password)).expect("import");
    assert!(
        saw.load(std::sync::atomic::Ordering::SeqCst),
        "the keystore must stay .partial until the disabled hold is durable"
    );
    assert!(
        keystore_dir.path().join(format!("{pk_hex}.json")).exists(),
        "a finished import publishes the keystore json"
    );
    assert!(!store.is_signing_enabled(&pk));
}

/// The persisted hold deadline is sampled after the staged keystore bytes are written.
#[test]
fn hold_deadline_is_sampled_after_keystore_io() {
    let composite = create_empty_composite_signer();
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, pubkey_map, _rx) =
        test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));
    let validators_dir = TempDir::new().unwrap();
    let path = validators_dir.path().join("validators.toml");
    std::fs::write(
        &path,
        "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n",
    )
    .unwrap();
    let store = Arc::new(ValidatorStore::load_from_config(&path).unwrap());
    let (tx, _rx2) = watch::channel(0u64);
    let denylist = Arc::new(crate::deletion_denylist::DeletionDenylist::empty_at(
        keystore_dir.path().join(".rvc.deleted_keys"),
    ));
    let admissions = Arc::new(crate::key_admission::KeyAdmissionService::new(
        pubkey_map,
        tx,
        Arc::clone(&composite),
        store,
        denylist,
        None,
        Arc::new(MonotonicEpochClock::new(0, 12_000)),
    ));
    let adapter = adapter.with_admission_service(admissions);
    adapter.set_doppelganger_window(std::time::Duration::from_secs(30));

    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let seen = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let seen_hook = std::sync::Arc::clone(&seen);
    adapter.set_during_blocking_hook(std::sync::Arc::new(move || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        seen_hook.store(now, std::sync::atomic::Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_secs(2));
    }));

    let password = "testpass";
    let keystore = Keystore::encrypt(
        &sk,
        password.as_bytes(),
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    let json = keystore.to_json().expect("json");
    block_on(adapter.import_keystore(&json, password)).expect("import");
    let disk = ValidatorStore::load_from_config(&path).expect("reload");
    let deadline =
        disk.get_config(&pk).and_then(|cfg| cfg.doppelganger_hold_until).expect("hold written");
    let seen_at = seen.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        deadline >= seen_at.saturating_add(31),
        "the hold deadline must be taken after keystore io, deadline {deadline} seen {seen_at}"
    );
}

/// A failed import unpublishes the key before it deletes the keystore files.
#[test]
fn rollback_revokes_before_discarding_keystore_files() {
    let composite = create_empty_composite_signer();
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, pubkey_map, _rx) =
        test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));
    let validators_dir = TempDir::new().unwrap();
    let path = validators_dir.path().join("validators.toml");
    std::fs::write(
        &path,
        "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n",
    )
    .unwrap();
    let store = Arc::new(ValidatorStore::load_from_config(&path).unwrap());
    let (tx, _rx2) = watch::channel(0u64);
    let denylist = Arc::new(crate::deletion_denylist::DeletionDenylist::empty_at(
        keystore_dir.path().join(".rvc.deleted_keys"),
    ));
    let admissions = Arc::new(crate::key_admission::KeyAdmissionService::new(
        pubkey_map,
        tx,
        Arc::clone(&composite),
        store,
        denylist,
        None,
        Arc::new(MonotonicEpochClock::new(0, 12_000)),
    ));
    let adapter = adapter.with_admission_service(admissions);

    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let signer_at_discard = Arc::new(AtomicBool::new(true));
    let flag = Arc::clone(&signer_at_discard);
    let composite_hook = Arc::clone(&composite);
    adapter.set_before_discard_hook(Arc::new(move || {
        flag.store(composite_hook.has_local_key(&pk), std::sync::atomic::Ordering::SeqCst);
    }));
    adapter.fail_after_admit();

    let password = "testpass";
    let keystore = Keystore::encrypt(
        &sk,
        password.as_bytes(),
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    let json = keystore.to_json().expect("json");
    let err = block_on(adapter.import_keystore(&json, password));
    assert!(err.is_err(), "directory sync fault must fail the import");
    assert!(
        !signer_at_discard.load(std::sync::atomic::Ordering::SeqCst),
        "revoke must drop the signer before the keystore files are discarded"
    );
}

/// A crash while `*.json` is still boot-visible must not find the hold row already gone.
///
/// `register_loaded_validators` enables a loaded key that has no row.
#[test]
fn failed_import_keeps_the_hold_row_until_the_keystore_json_is_unlinked() {
    let composite = create_empty_composite_signer();
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, pubkey_map, _rx) =
        test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));
    let validators_dir = TempDir::new().unwrap();
    let path = validators_dir.path().join("validators.toml");
    std::fs::write(
        &path,
        "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n",
    )
    .unwrap();
    let store = Arc::new(ValidatorStore::load_from_config(&path).unwrap());
    let (tx, _rx2) = watch::channel(0u64);
    let denylist = Arc::new(crate::deletion_denylist::DeletionDenylist::empty_at(
        keystore_dir.path().join(".rvc.deleted_keys"),
    ));
    let admissions = Arc::new(crate::key_admission::KeyAdmissionService::new(
        pubkey_map,
        tx,
        Arc::clone(&composite),
        Arc::clone(&store),
        denylist,
        None,
        Arc::new(MonotonicEpochClock::new(0, 12_000)),
    ));
    let adapter = adapter.with_admission_service(admissions);
    adapter.set_doppelganger_window(std::time::Duration::from_secs(30));

    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let json_path = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    let crash_safe = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&crash_safe);
    let path_hook = path.clone();
    let json_hook = json_path.clone();
    let composite_hook = Arc::clone(&composite);
    adapter.set_before_discard_hook(Arc::new(move || {
        let disk = ValidatorStore::load_from_config(&path_hook).expect("reload");
        let disabled_row = disk.has_validator(&pk) && !disk.is_signing_enabled(&pk);
        flag.store(
            json_hook.exists() && disabled_row && !composite_hook.has_local_key(&pk),
            std::sync::atomic::Ordering::SeqCst,
        );
    }));
    adapter.fail_after_admit();

    let password = "testpass";
    let keystore = Keystore::encrypt(
        &sk,
        password.as_bytes(),
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    let json = keystore.to_json().expect("json");
    assert!(block_on(adapter.import_keystore(&json, password)).is_err());
    assert!(
        crash_safe.load(std::sync::atomic::Ordering::SeqCst),
        "a crash before unlink must keep a disabled row while the keystore json is boot-visible"
    );
    assert!(!json_path.exists(), "a finished rollback unlinks the keystore json");
    let disk = ValidatorStore::load_from_config(&path).unwrap();
    assert!(
        !disk.has_validator(&pk),
        "the hold row is removed only after the keystore json is gone"
    );
}

/// An unlink that does not stick leaves a plain disabled row, not a hold.
#[test]
fn failed_unlink_keeps_a_disabled_tombstone() {
    let composite = create_empty_composite_signer();
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, pubkey_map, _rx) =
        test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));
    let validators_dir = TempDir::new().unwrap();
    let path = validators_dir.path().join("validators.toml");
    std::fs::write(
        &path,
        "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n",
    )
    .unwrap();
    let store = Arc::new(ValidatorStore::load_from_config(&path).unwrap());
    let (tx, _rx2) = watch::channel(0u64);
    let denylist = Arc::new(crate::deletion_denylist::DeletionDenylist::empty_at(
        keystore_dir.path().join(".rvc.deleted_keys"),
    ));
    let admissions = Arc::new(crate::key_admission::KeyAdmissionService::new(
        pubkey_map,
        tx,
        Arc::clone(&composite),
        store,
        denylist,
        None,
        Arc::new(MonotonicEpochClock::new(0, 12_000)),
    ));
    let adapter = adapter.with_admission_service(admissions);
    adapter.set_doppelganger_window(std::time::Duration::from_secs(30));

    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let json_path = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    let locked_dir = keystore_dir.path().to_path_buf();
    adapter.set_before_discard_hook(Arc::new(move || {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&locked_dir).unwrap().permissions();
        perms.set_mode(0o555);
        std::fs::set_permissions(&locked_dir, perms).unwrap();
    }));
    adapter.fail_after_admit();

    let password = "testpass";
    let keystore = Keystore::encrypt(
        &sk,
        password.as_bytes(),
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    let json = keystore.to_json().expect("json");
    assert!(block_on(adapter.import_keystore(&json, password)).is_err());

    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(keystore_dir.path()).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(keystore_dir.path(), perms).unwrap();

    assert!(json_path.exists(), "a failed unlink must leave the keystore json");
    let disk = ValidatorStore::load_from_config(&path).unwrap();
    assert!(disk.has_validator(&pk), "a failed unlink must keep a validators row");
    assert!(!disk.is_signing_enabled(&pk), "the tombstone row must be disabled");
    assert!(
        disk.get_config(&pk).unwrap().doppelganger_hold_until.is_none(),
        "the tombstone must not be a hold boot can re-enable"
    );
}

/// Metadata or directory sync failing after the `*.json` rename must not drop the hold first.
#[test]
fn publish_failure_after_rename_keeps_the_hold_until_the_json_is_unlinked() {
    let composite = create_empty_composite_signer();
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, pubkey_map, _rx) =
        test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));
    let validators_dir = TempDir::new().unwrap();
    let path = validators_dir.path().join("validators.toml");
    std::fs::write(
        &path,
        "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n",
    )
    .unwrap();
    let store = Arc::new(ValidatorStore::load_from_config(&path).unwrap());
    let (tx, _rx2) = watch::channel(0u64);
    let denylist = Arc::new(crate::deletion_denylist::DeletionDenylist::empty_at(
        keystore_dir.path().join(".rvc.deleted_keys"),
    ));
    let admissions = Arc::new(crate::key_admission::KeyAdmissionService::new(
        pubkey_map,
        tx,
        Arc::clone(&composite),
        store,
        denylist,
        None,
        Arc::new(MonotonicEpochClock::new(0, 12_000)),
    ));
    let adapter = adapter.with_admission_service(admissions);
    adapter.set_doppelganger_window(std::time::Duration::from_secs(30));
    adapter.fail_after_keystore_rename();

    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let json_path = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    let crash_safe = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&crash_safe);
    let path_hook = path.clone();
    let json_hook = json_path.clone();
    adapter.set_before_discard_hook(Arc::new(move || {
        let disk = ValidatorStore::load_from_config(&path_hook).expect("reload");
        let disabled_row = disk.has_validator(&pk) && !disk.is_signing_enabled(&pk);
        flag.store(json_hook.exists() && disabled_row, std::sync::atomic::Ordering::SeqCst);
    }));

    let password = "testpass";
    let keystore = Keystore::encrypt(
        &sk,
        password.as_bytes(),
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    let json = keystore.to_json().expect("json");
    assert!(block_on(adapter.import_keystore(&json, password)).is_err());
    assert!(
        crash_safe.load(std::sync::atomic::Ordering::SeqCst),
        "a crash after the json rename must keep the disabled hold while the keystore is boot-visible"
    );
    assert!(!json_path.exists(), "a finished publish rollback unlinks the keystore json");
    let disk = ValidatorStore::load_from_config(&path).unwrap();
    assert!(
        !disk.has_validator(&pk),
        "the hold row is removed only after the keystore json is gone"
    );
}

/// A refresh that wins the same pubkey must keep its signer after this import's AlreadyPresent.
#[test]
fn already_present_import_does_not_unpublish_a_concurrent_refresh() {
    use doppelganger::ForwardWindowStatus;

    let composite = create_empty_composite_signer();
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, pubkey_map, _rx) =
        test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));
    let validators_dir = TempDir::new().unwrap();
    let path = validators_dir.path().join("validators.toml");
    std::fs::write(
        &path,
        "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n",
    )
    .unwrap();
    let store = Arc::new(ValidatorStore::load_from_config(&path).unwrap());
    let (tx, _rx2) = watch::channel(0u64);
    let denylist = Arc::new(crate::deletion_denylist::DeletionDenylist::empty_at(
        keystore_dir.path().join(".rvc.deleted_keys"),
    ));
    let db: Arc<dyn slashing::SlashingDbReader> =
        Arc::new(SlashingDb::open_in_memory().expect("slashing db"));
    let machine = Arc::new(ForwardWindowMachine::new(db, 2, [0xabu8; 32]));
    let admissions = Arc::new(crate::key_admission::KeyAdmissionService::new(
        Arc::clone(&pubkey_map),
        tx,
        Arc::clone(&composite),
        Arc::clone(&store),
        denylist,
        Some(Arc::clone(&machine)),
        Arc::new(MonotonicEpochClock::new(0, 12_000)),
    ));
    let adapter = adapter.with_admission_service(Arc::clone(&admissions));
    adapter.set_doppelganger_window(std::time::Duration::from_secs(30));

    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let public = sk.public_key();
    // Test-only: recreate the same key for the refresh admit. Never log these bytes.
    #[allow(clippy::disallowed_methods)]
    let secret_bytes = sk.to_bytes();
    let refresh = Arc::clone(&admissions);
    adapter.set_before_admit_hook(Arc::new(move || {
        let secret = SecretKey::from_bytes(&secret_bytes).expect("secret");
        refresh
            .admit(secret, crate::key_admission::AdmissionSource::RawSecret)
            .expect("refresh admit");
    }));

    let password = "testpass";
    let keystore = Keystore::encrypt(
        &sk,
        password.as_bytes(),
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    let json = keystore.to_json().expect("json");
    let err = block_on(adapter.import_keystore(&json, password)).expect_err("duplicate");
    assert!(
        matches!(err, ImportKeystoreError::Duplicate),
        "a lost race must be a duplicate, got {err:?}"
    );
    assert!(composite.has_local_key(&pk), "the refresh admission must still be signing");
    assert!(pubkey_map.read().contains_key(&pk), "the refresh map entry must stay");
    assert!(
        store.has_validator(&pk),
        "the rollback must not remove the row the refresh admitted over"
    );
    assert_ne!(
        machine.status(&public),
        ForwardWindowStatus::Unmonitored,
        "the refresh forward window must stay"
    );
    let live_json = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    assert!(!live_json.exists(), "this import must not leave a live keystore json");
    let secret = keystore_dir.path().join(".rvc.keymanager-secrets").join(pubkey_hex(pk));
    assert!(!secret.exists(), "a lost race must not leave this import's password secret");
}

/// A refresh paused after its map insert, before `notify`, still owns the signer and the hold.
#[test]
fn already_present_import_leaves_a_midflight_refresh_hold() {
    use std::sync::mpsc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let composite = create_empty_composite_signer();
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, pubkey_map, _rx) =
        test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));
    let validators_dir = TempDir::new().unwrap();
    let path = validators_dir.path().join("validators.toml");
    std::fs::write(
        &path,
        "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n",
    )
    .unwrap();
    let store = Arc::new(ValidatorStore::load_from_config(&path).unwrap());
    let (tx, _rx2) = watch::channel(0u64);
    let denylist = Arc::new(crate::deletion_denylist::DeletionDenylist::empty_at(
        keystore_dir.path().join(".rvc.deleted_keys"),
    ));
    let admissions = Arc::new(crate::key_admission::KeyAdmissionService::new(
        Arc::clone(&pubkey_map),
        tx,
        Arc::clone(&composite),
        Arc::clone(&store),
        denylist,
        None,
        Arc::new(MonotonicEpochClock::new(0, 12_000)),
    ));
    let adapter = adapter.with_admission_service(Arc::clone(&admissions));
    let window_secs = 30u64;
    adapter.set_doppelganger_window(Duration::from_secs(window_secs));

    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    // Test-only: recreate the same key for the refresh admit. Never log these bytes.
    #[allow(clippy::disallowed_methods)]
    let secret_bytes = sk.to_bytes();

    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let entered_tx = Arc::new(std::sync::Mutex::new(Some(entered_tx)));
    let release_rx = Arc::new(std::sync::Mutex::new(Some(release_rx)));
    let release_on_drop = ReleaseOnDrop(Arc::new(std::sync::Mutex::new(Some(release_tx.clone()))));
    admissions.pause_once_after_map_insert(move || {
        if let Some(tx) = entered_tx.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = tx.send(());
        }
        if let Some(rx) = release_rx.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = rx.recv();
        }
    });

    let refresh = Arc::clone(&admissions);
    let entered_rx = Arc::new(std::sync::Mutex::new(Some(entered_rx)));
    let refresh_thread = Arc::new(std::sync::Mutex::new(None));
    let thread_slot = Arc::clone(&refresh_thread);
    adapter.set_before_admit_hook(Arc::new(move || {
        let refresh = Arc::clone(&refresh);
        let handle = std::thread::spawn(move || {
            let secret = SecretKey::from_bytes(&secret_bytes).expect("secret");
            refresh
                .admit(secret, crate::key_admission::AdmissionSource::RawSecret)
                .expect("refresh admit");
        });
        *thread_slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(handle);
        let rx = entered_rx.lock().unwrap_or_else(|p| p.into_inner()).take();
        rx.expect("pause channel")
            .recv_timeout(Duration::from_secs(10))
            .expect("refresh paused after the map insert");
    }));

    let started = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let password = "testpass";
    let keystore = Keystore::encrypt(
        &sk,
        password.as_bytes(),
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    let json = keystore.to_json().expect("json");
    let err = block_on(adapter.import_keystore(&json, password)).expect_err("duplicate");
    assert!(
        matches!(err, ImportKeystoreError::Duplicate),
        "a lost race must be a duplicate, got {err:?}"
    );

    let paused =
        store.get_config(&pk).expect("the hold row must survive while the refresh is paused");
    let hold = paused.doppelganger_hold_until.expect("the import hold must still be stored");
    assert!(!paused.enabled, "the held row must stay disabled while the refresh is paused");
    assert!(
        composite.has_local_key(&pk),
        "the refresh signer must already be installed before its generation bump"
    );

    release_on_drop.0.lock().unwrap_or_else(|p| p.into_inner()).take();
    release_tx.send(()).expect("release the refresh");
    let handle =
        refresh_thread.lock().unwrap_or_else(|p| p.into_inner()).take().expect("refresh thread");
    handle.join().expect("refresh admit finishes");

    let finished = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    assert!(composite.has_local_key(&pk), "the refresh signer must stay enabled");
    assert!(pubkey_map.read().contains_key(&pk), "the refresh map entry must stay");
    let cfg = store.get_config(&pk).expect("the refresh must end with a row");
    assert_eq!(cfg.doppelganger_hold_until, Some(hold), "the refresh must keep the import hold");
    assert!(!cfg.enabled, "a correct hold leaves the row disabled");
    assert!(hold >= started.saturating_add(window_secs));
    assert!(hold <= finished.saturating_add(window_secs));
    let disk = ValidatorStore::load_from_config(&path).unwrap();
    let disk_cfg = disk.get_config(&pk).expect("the hold must be durable");
    assert_eq!(disk_cfg.doppelganger_hold_until, Some(hold));
    assert!(!disk_cfg.enabled);
    let live_json = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    assert!(!live_json.exists(), "AlreadyPresent must not publish this import's keystore");
}

/// A zero-window import that loses the race after rename must not leave a boot-loadable keystore.
///
/// The refresh inserts its signer and map, then its validators-row write fails and
/// it rolls that signer back. Both admissions failed, so boot must not load the key.
#[test]
fn late_already_present_with_a_failed_refresh_row_is_not_boot_loadable() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::mpsc;
    use std::time::Duration;

    use secrecy::SecretString;

    let composite = create_empty_composite_signer();
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, pubkey_map, _rx) =
        test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));
    let validators_dir = TempDir::new().unwrap();
    let path = validators_dir.path().join("validators.toml");
    std::fs::write(
        &path,
        "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n",
    )
    .unwrap();
    let store = Arc::new(ValidatorStore::load_from_config(&path).unwrap());
    let (tx, _rx2) = watch::channel(0u64);
    let denylist = Arc::new(crate::deletion_denylist::DeletionDenylist::empty_at(
        keystore_dir.path().join(".rvc.deleted_keys"),
    ));
    let admissions = Arc::new(crate::key_admission::KeyAdmissionService::new(
        Arc::clone(&pubkey_map),
        tx,
        Arc::clone(&composite),
        Arc::clone(&store),
        denylist,
        None,
        Arc::new(MonotonicEpochClock::new(0, 12_000)),
    ));
    let adapter = adapter.with_admission_service(Arc::clone(&admissions));

    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    // Test-only: recreate the same key for the refresh admit. Never log these bytes.
    #[allow(clippy::disallowed_methods)]
    let secret_bytes = sk.to_bytes();

    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let entered_tx = Arc::new(std::sync::Mutex::new(Some(entered_tx)));
    let release_rx = Arc::new(std::sync::Mutex::new(Some(release_rx)));
    let release_on_drop = ReleaseOnDrop(Arc::new(std::sync::Mutex::new(Some(release_tx.clone()))));
    let locked_validators = validators_dir.path().to_path_buf();
    let _restore_validators = RestoreDirPerms(locked_validators.clone());
    admissions.pause_once_after_map_insert(move || {
        let mut perms = std::fs::metadata(&locked_validators).unwrap().permissions();
        perms.set_mode(0o555);
        std::fs::set_permissions(&locked_validators, perms).unwrap();
        if let Some(tx) = entered_tx.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = tx.send(());
        }
        if let Some(rx) = release_rx.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = rx.recv();
        }
    });

    let refresh = Arc::clone(&admissions);
    let entered_rx = Arc::new(std::sync::Mutex::new(Some(entered_rx)));
    let refresh_thread = Arc::new(std::sync::Mutex::new(None));
    let thread_slot = Arc::clone(&refresh_thread);
    adapter.set_before_admit_hook(Arc::new(move || {
        let refresh = Arc::clone(&refresh);
        let handle = std::thread::spawn(move || {
            let secret = SecretKey::from_bytes(&secret_bytes).expect("secret");
            refresh.admit(secret, crate::key_admission::AdmissionSource::RawSecret)
        });
        *thread_slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(handle);
        let rx = entered_rx.lock().unwrap_or_else(|p| p.into_inner()).take();
        rx.expect("pause channel")
            .recv_timeout(Duration::from_secs(10))
            .expect("refresh paused after the map insert");
    }));

    let password = "testpass";
    let keystore = Keystore::encrypt(
        &sk,
        password.as_bytes(),
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    let json = keystore.to_json().expect("json");
    let err = block_on(adapter.import_keystore(&json, password)).expect_err("duplicate");
    assert!(
        matches!(err, ImportKeystoreError::Duplicate),
        "a lost race after rename must be a duplicate, got {err:?}"
    );

    release_on_drop.0.lock().unwrap_or_else(|p| p.into_inner()).take();
    release_tx.send(()).expect("release the refresh");
    let handle =
        refresh_thread.lock().unwrap_or_else(|p| p.into_inner()).take().expect("refresh thread");
    let refresh_result = handle.join().expect("refresh thread");
    assert!(refresh_result.is_err(), "the refresh row write must fail, got {refresh_result:?}");
    assert!(!composite.has_local_key(&pk), "a failed refresh must roll its signer back");
    assert!(!pubkey_map.read().contains_key(&pk), "a failed refresh must roll its map entry back");

    let live_json = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    assert!(!live_json.exists(), "this import's renamed keystore must not stay boot-visible");
    let secret = keystore_dir.path().join(".rvc.keymanager-secrets").join(pubkey_hex(pk));
    assert!(!secret.exists(), "AlreadyPresent must remove the import password secret");
    let mut passwords = std::collections::HashMap::new();
    passwords.insert("*".to_string(), SecretString::from(password.to_string()));
    match crypto::KeyManager::load_from_directory(keystore_dir.path(), &passwords) {
        Ok(km) => assert!(!km.contains(&pk), "boot must not load a key both admissions failed"),
        Err(crypto::KeyManagerError::NoKeystoreFiles) => {}
        Err(e) => panic!("boot load failed unexpectedly: {e}"),
    }
}

/// Sends the refresh-release token if the test fails while the admit is paused.
struct ReleaseOnDrop(Arc<std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        if let Some(tx) = self.0.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = tx.send(());
        }
    }
}

/// A tombstone import rollback and a DELETE that waits for `tracked_keys` both finish.
///
/// DELETE takes `tracked_keys` and then `state_lock`. The import's disable
/// listener takes `state_lock` after the import drops `tracked_keys`. The
/// timeout is the failure mode.
#[test]
fn tombstone_disable_does_not_deadlock_with_delete() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::mpsc;
    use std::time::Instant;

    use keymanager_api::lifecycle::ConfigTouch;
    use keymanager_api::traits::ValidatorManager;
    use keymanager_api::{DoppelgangerLifecycle, ImportKind};

    let composite = create_empty_composite_signer();
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, pubkey_map, _rx) =
        test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));
    let validators_dir = TempDir::new().unwrap();
    let path = validators_dir.path().join("validators.toml");
    std::fs::write(
        &path,
        "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n",
    )
    .unwrap();
    let store = Arc::new(ValidatorStore::load_from_config(&path).unwrap());
    let (tx, _rx2) = watch::channel(0u64);
    let denylist = Arc::new(crate::deletion_denylist::DeletionDenylist::empty_at(
        keystore_dir.path().join(".rvc.deleted_keys"),
    ));
    let admissions = Arc::new(crate::key_admission::KeyAdmissionService::new(
        pubkey_map,
        tx,
        Arc::clone(&composite),
        Arc::clone(&store),
        denylist,
        None,
        Arc::new(MonotonicEpochClock::new(0, 12_000)),
    ));
    let adapter = Arc::new(adapter.with_admission_service(admissions));
    adapter.set_doppelganger_window(std::time::Duration::from_secs(30));
    adapter.fail_after_admit();

    let vm = Arc::new(super::ValidatorManagerAdapter::new(Arc::clone(&store)));
    let vm_dyn: Arc<dyn ValidatorManager> = vm;
    let life = Arc::new(DoppelgangerLifecycle::new(
        std::time::Duration::from_secs(30),
        Arc::new(super::DoppelgangerDisabledMonitor::new()),
        vm_dyn,
    ));
    let listener_ran = Arc::new(AtomicBool::new(false));
    let ran = Arc::clone(&listener_ran);
    let life_listener = Arc::clone(&life);
    store.set_disable_listener(Arc::new(move |pubkey| {
        ran.store(true, std::sync::atomic::Ordering::SeqCst);
        life_listener.cancel_enable_on_disable(pubkey);
    }));

    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    block_on(async {
        life.rearm_persisted_hold(pk, std::time::Duration::from_secs(60));
    });
    assert!(life.current_cancel_token(&pk).is_some(), "the real enable token must be armed");

    let (import_at_rollback_tx, import_at_rollback_rx) = mpsc::channel::<()>();
    let (delete_started_tx, delete_started_rx) = mpsc::channel::<()>();
    let delete_started_rx = Arc::new(std::sync::Mutex::new(Some(delete_started_rx)));
    let locked_dir = keystore_dir.path().to_path_buf();
    adapter.set_before_discard_hook(Arc::new(move || {
        let mut perms = std::fs::metadata(&locked_dir).unwrap().permissions();
        perms.set_mode(0o555);
        std::fs::set_permissions(&locked_dir, perms).unwrap();
        import_at_rollback_tx.send(()).expect("import reached rollback");
        delete_started_rx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
            .expect("delete signal")
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("DELETE did not start");
    }));
    let _restore_perms = RestoreDirPerms(keystore_dir.path().to_path_buf());

    let password = "testpass";
    let keystore = Keystore::encrypt(
        &sk,
        password.as_bytes(),
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    let json = keystore.to_json().expect("json");

    let (import_done_tx, import_done_rx) = mpsc::channel();
    let import_adapter = Arc::clone(&adapter);
    std::thread::spawn(move || {
        let result = block_on(import_adapter.import_keystore(&json, password));
        let _ = import_done_tx.send(result);
    });

    let (delete_done_tx, delete_done_rx) = mpsc::channel::<Result<(), String>>();
    let delete_adapter = Arc::clone(&adapter);
    let delete_life = Arc::clone(&life);
    std::thread::spawn(move || {
        if import_at_rollback_rx.recv_timeout(std::time::Duration::from_secs(10)).is_err() {
            let _ = delete_done_tx.send(Err("import never reached the tombstone rollback".into()));
            return;
        }
        delete_started_tx.send(()).expect("signal the DELETE start");
        let _ = delete_adapter.delete_exported_keystore_then(&pk, &[pk], &mut |result| {
            let touch = match result {
                Ok(present) => ConfigTouch::Apply { keystore_present: *present },
                Err(_) => ConfigTouch::Skip,
            };
            delete_life.finish_delete(&pk, ImportKind::Local, touch);
        });
        let _ = delete_done_tx.send(Ok(()));
    });

    let budget = std::time::Duration::from_secs(5);
    let started = Instant::now();
    let import_result = import_done_rx
        .recv_timeout(budget)
        .unwrap_or_else(|_| panic!("deadlock: tombstone import and DELETE wait for each other"));
    let delete_result =
        delete_done_rx.recv_timeout(budget.saturating_sub(started.elapsed())).unwrap_or_else(
            |_| panic!("deadlock: DELETE did not finish after the import released tracked_keys"),
        );

    assert!(import_result.is_err(), "the unlink failure must still fail the import");
    delete_result.expect("DELETE finishes once tracked_keys is free");
    assert!(
        listener_ran.load(std::sync::atomic::Ordering::SeqCst),
        "the real disable listener must still run after tracked_keys is released"
    );
    assert!(life.current_cancel_token(&pk).is_none(), "the enable token must be cancelled");
}

/// A dropped keymanager handler never calls `DoppelgangerLifecycle::on_import`.
///
/// The blocking import still admits the key. While Pending, `SignerService`
/// refuses signing. Reloading the validators file must still show
/// `enabled = false` with the hold (admit's write, not only the adapter
/// pre-hold).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[tracing_test::traced_test]
async fn disconnect_import_withholds_signing_without_on_import() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use axum::extract::{Json, State};
    use axum::http::HeaderMap;
    use doppelganger::{ForwardWindowStatus, SigningEnablement};
    use eth_types::{ForkSchedule, Root};
    use keymanager_api::handlers::{import_keystores, AppState};
    use keymanager_api::types::ImportKeystoresRequest;
    use keymanager_api::DoppelgangerLifecycle;
    use parking_lot::{Condvar, Mutex as ParkMutex};
    use signer::{SignerError, SignerService, ValidatorSigner};

    const PASSWORD: &str = "testpass";
    const GVR: Root = [0xabu8; 32];

    struct Gate {
        entered: AtomicBool,
        release: AtomicBool,
        lock: ParkMutex<()>,
        cv: Condvar,
    }

    impl Gate {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                entered: AtomicBool::new(false),
                release: AtomicBool::new(false),
                lock: ParkMutex::new(()),
                cv: Condvar::new(),
            })
        }

        fn hook(self: &Arc<Self>) -> Arc<dyn Fn() + Send + Sync> {
            let gate = Arc::clone(self);
            Arc::new(move || {
                let mut guard = gate.lock.lock();
                gate.entered.store(true, Ordering::SeqCst);
                while !gate.release.load(Ordering::SeqCst) {
                    gate.cv.wait(&mut guard);
                }
            })
        }

        fn release(&self) {
            let _guard = self.lock.lock();
            self.release.store(true, Ordering::SeqCst);
            self.cv.notify_all();
        }
    }

    /// Releases the blocking import if a later assert panics.
    struct ReleaseOnDrop(Arc<Gate>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    let composite = create_empty_composite_signer();
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, pubkey_map, _rx) =
        test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));
    let validators_dir = TempDir::new().unwrap();
    let path = validators_dir.path().join("validators.toml");
    std::fs::write(
        &path,
        "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n",
    )
    .unwrap();
    let store = Arc::new(ValidatorStore::load_from_config(&path).unwrap());
    let (tx, _rx2) = watch::channel(0u64);
    let denylist = Arc::new(crate::deletion_denylist::DeletionDenylist::empty_at(
        keystore_dir.path().join(".rvc.deleted_keys"),
    ));
    let db = Arc::new(SlashingDb::open_in_memory().expect("slashing db"));
    db.set_genesis_validators_root(&GVR).expect("gvr");
    let reader: Arc<dyn slashing::SlashingDbReader> = Arc::clone(&db) as _;
    let machine = Arc::new(ForwardWindowMachine::new(reader, 2, GVR));
    let admissions = Arc::new(crate::key_admission::KeyAdmissionService::new(
        Arc::clone(&pubkey_map),
        tx,
        Arc::clone(&composite),
        Arc::clone(&store),
        denylist,
        Some(Arc::clone(&machine)),
        Arc::new(MonotonicEpochClock::new(0, 12_000)),
    ));
    let adapter = Arc::new(adapter.with_admission_service(admissions));
    adapter.set_doppelganger_window(Duration::from_secs(30));

    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let public = sk.public_key();

    // Drop the adapter pre-hold so reload asserts admit's own persist
    // (`enabled=false` / hold). Otherwise those writes are masked.
    let wipe_store = Arc::clone(&store);
    let wipe_pk = pk;
    let wiped = Arc::new(AtomicBool::new(false));
    let wiped_flag = Arc::clone(&wiped);
    adapter.set_before_admit_hook(Arc::new(move || {
        if let Ok(Some(_)) = wipe_store.remove_validator_durable(&wipe_pk) {
            wiped_flag.store(true, Ordering::SeqCst);
        }
    }));

    let admitted = Arc::new(AtomicBool::new(false));
    let admitted_flag = Arc::clone(&admitted);
    adapter.set_after_admit_hook(Arc::new(move || {
        admitted_flag.store(true, Ordering::SeqCst);
    }));

    let gate = Gate::new();
    let _release_on_drop = ReleaseOnDrop(Arc::clone(&gate));
    adapter.set_during_blocking_hook(gate.hook());

    let keystore = Keystore::encrypt(
        &sk,
        PASSWORD.as_bytes(),
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    let json = keystore.to_json().expect("json");

    let vm = Arc::new(ValidatorManagerAdapter::new(Arc::clone(&store)));
    let vm_dyn: Arc<dyn ValidatorManager> = vm;
    let epoch_provider: Arc<dyn Fn() -> eth_types::Epoch + Send + Sync> = Arc::new(|| 0);
    let monitor = Arc::new(ForwardWindowMonitor::new(Arc::clone(&machine), epoch_provider));
    let life =
        Arc::new(DoppelgangerLifecycle::new(Duration::from_secs(30), monitor, Arc::clone(&vm_dyn)));
    let (remote, _, _) = test_remote_adapter(Arc::clone(&composite), None);
    let state = Arc::new(AppState {
        keystore_manager: Arc::clone(&adapter) as Arc<dyn KeystoreManager>,
        slashing_protection: Arc::new(SlashingProtectionAdapter::new_in_free_window(
            Arc::clone(&db),
            GVR,
        )),
        validator_manager: Arc::clone(&vm_dyn),
        doppelganger: Arc::clone(&life),
        remote_key_manager: Arc::new(remote),
        config_manager: Arc::new(ValidatorConfigManagerAdapter::new(Arc::clone(&store))),
        exit_manager: None,
        allow_insecure_remote_signer: false,
        attesting_enabled: Arc::new(AtomicBool::new(true)),
        attesting_enabled_gauge: crate::metrics::RvcMetrics::for_test().attesting_enabled,
        last_set_attesting_enabled: std::sync::Mutex::new(None),
        import_keystores_rate: std::sync::Mutex::new(std::collections::HashMap::new()),
        remote_key_limits: Default::default(),
    });

    let handle = tokio::spawn({
        let state = Arc::clone(&state);
        let json = json.clone();
        async move {
            import_keystores(
                State(state),
                HeaderMap::new(),
                Json(ImportKeystoresRequest {
                    keystores: vec![json],
                    passwords: vec![PASSWORD.to_string()],
                    slashing_protection: None,
                }),
            )
            .await
        }
    });

    let started = std::time::Instant::now();
    while !gate.entered.load(Ordering::SeqCst) {
        assert!(started.elapsed() < Duration::from_secs(10), "blocking import never entered");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    handle.abort();
    let aborted = handle.await;
    assert!(aborted.is_err(), "dropping the handler future cancels the await");

    gate.release();
    let started = std::time::Instant::now();
    while !admitted.load(Ordering::SeqCst) {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "dropped handler must still finish admit"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // The blocking pool drops the result of the import after the admit.
    let warned = || check_disconnect_warnings(&global_log().lines().collect::<Vec<_>>(), &pk, 1);
    while warned().is_err() && started.elapsed() < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    warned().unwrap();

    assert!(wiped.load(Ordering::SeqCst), "before_admit must remove the adapter pre-hold row");
    assert!(
        life.current_cancel_token(&pk).is_none(),
        "disconnect skips on_import, so no enable task is armed"
    );
    assert_eq!(
        machine.status(&public),
        ForwardWindowStatus::Pending,
        "admit registers the import without on_import"
    );

    let enablement: Arc<dyn SigningEnablement> = Arc::clone(&machine) as _;
    let signer = SignerService::for_test(Arc::clone(&composite), Arc::clone(&db))
        .with_enablement(enablement);
    let sign_result =
        signer.sign_block(&[0xcd; 32], 1, &public, &ForkSchedule::unscheduled_gloas(), &GVR).await;
    assert!(
        matches!(sign_result, Err(SignerError::BlockedByDoppelganger)),
        "SignerService must refuse while Pending, got {sign_result:?}"
    );

    let disk = ValidatorStore::load_from_config(&path).expect("reload validators file");
    assert!(
        !disk.is_signing_enabled(&pk),
        "admit must persist enabled=false (not only the adapter pre-hold)"
    );
    assert!(
        disk.get_config(&pk).and_then(|cfg| cfg.doppelganger_hold_until).is_some(),
        "admit must persist the doppelganger hold"
    );
}

fn validators_backed_adapter(
    dir: &std::path::Path,
) -> (KeystoreManagerAdapter, Arc<CompositeSigner>, TempDir) {
    let composite = create_empty_composite_signer();
    let (adapter, pubkey_map, _rx) =
        test_keystore_adapter(dir.to_path_buf(), Arc::clone(&composite));
    let validators_dir = TempDir::new().unwrap();
    let path = validators_dir.path().join("validators.toml");
    std::fs::write(
        &path,
        "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n",
    )
    .unwrap();
    let store = Arc::new(ValidatorStore::load_from_config(&path).unwrap());
    let (tx, _rx2) = watch::channel(0u64);
    let denylist = Arc::new(crate::deletion_denylist::DeletionDenylist::empty_at(
        dir.join(".rvc.deleted_keys"),
    ));
    let admissions = Arc::new(crate::key_admission::KeyAdmissionService::new(
        pubkey_map,
        tx,
        Arc::clone(&composite),
        store,
        Arc::clone(&denylist),
        None,
        Arc::new(MonotonicEpochClock::new(0, 12_000)),
    ));
    let adapter = adapter.with_admission_service(admissions).with_denylist(denylist);
    (adapter, composite, validators_dir)
}

fn encrypt_json(sk: &SecretKey, password: &str) -> String {
    let keystore = Keystore::encrypt(
        sk,
        password.as_bytes(),
        "m/12381/3600/0/0/0",
        crypto::EncryptionKdf::scrypt_cheap_for_tests(),
    )
    .expect("encrypt");
    keystore.to_json().expect("json")
}

fn secret_file(dir: &std::path::Path, pk: &[u8; 48]) -> std::path::PathBuf {
    dir.join(".rvc.keymanager-secrets").join(pubkey_hex(pk))
}

/// Import a key whose password is absent from `--password-file`, then boot.
#[tokio::test]
async fn imported_keystore_loads_on_boot_and_is_listed() {
    use std::sync::atomic::AtomicBool;

    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let json = encrypt_json(&sk, password);
    adapter.import_keystore(&json, password).await.expect("import");

    let password_file = keystore_dir.path().join("passwords.txt");
    std::fs::write(&password_file, "cafebabe=not-the-import-password\n").unwrap();
    let file_text = std::fs::read_to_string(&password_file).unwrap();
    assert!(!file_text.contains(password), "the password file must not hold the import password");

    let config = crate::config::Config {
        keystore_path: keystore_dir.path().to_path_buf(),
        password_file: Some(password_file),
        ..Default::default()
    };
    let loaded = crate::config::ServiceBuilder::for_test(config)
        .build_key_manager_owned_filtered(None)
        .expect("boot loads the persisted import password");
    assert!(loaded.contains(&pk), "boot must load the imported key");

    let booted = Arc::new(CompositeSigner::new(LocalSigner::new(loaded)));
    let (booted_adapter, _, _) = test_keystore_adapter(keystore_dir.path().to_path_buf(), booted);
    let slashing_db = Arc::new(SlashingDb::open_in_memory().unwrap());
    let validator_store = Arc::new(ValidatorStore::new([1u8; 20], 30_000_000));
    let token = "deadbeef".repeat(8);
    let server = keymanager_api::KeymanagerServer::new(
        keymanager_api::KeymanagerDeps {
            keystore_manager: Arc::new(booted_adapter),
            slashing_protection: Arc::new(SlashingProtectionAdapter::new_in_free_window(
                slashing_db,
                [0u8; 32],
            )),
            validator_manager: Arc::new(ValidatorManagerAdapter::new(Arc::clone(&validator_store))),
            doppelganger_monitor: Arc::new(DoppelgangerDisabledMonitor::new()),
            remote_key_manager: Arc::new(
                test_remote_adapter(create_empty_composite_signer(), None).0,
            ),
            config_manager: Arc::new(ValidatorConfigManagerAdapter::new(validator_store)),
            exit_manager: None,
            signing_quiesce: None,
            attesting_enabled_gauge: crate::metrics::RvcMetrics::for_test().attesting_enabled,
        },
        keymanager_api::KeymanagerSettings {
            token: token.clone().into(),
            addr: "127.0.0.1:0".parse().unwrap(),
            cors_origins: vec![],
            body_limit: keymanager_api::DEFAULT_BODY_LIMIT,
            allow_insecure_remote_signer: true,
            attesting_enabled: Arc::new(AtomicBool::new(true)),
            doppelganger_window: std::time::Duration::ZERO,
        },
    );
    let response = server
        .router()
        .oneshot(
            axum::http::Request::builder()
                .uri("/eth/v1/keystores")
                .header("Authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let listed: keymanager_api::types::ListKeystoresResponse =
        serde_json::from_slice(&body).unwrap();
    assert_eq!(listed.data.len(), 1);
    assert_eq!(listed.data[0].validating_pubkey, pubkey_hex(pk));
}

#[test]
fn import_error_has_no_value_of_an_invalid_keystore() {
    let dir = TempDir::new().unwrap();
    let (adapter, _, _) =
        test_keystore_adapter(dir.path().to_path_buf(), create_empty_composite_signer());
    let err = block_on(adapter.import_keystore(r#"{"crypto":"marker"}"#, "password"))
        .expect_err("crypto is not an object");
    assert!(matches!(err, ImportKeystoreError::InvalidKeystore(_)), "{err:?}");
    assert!(err.to_string().contains("at line 1 column "), "{err}");
    assert!(!err.to_string().contains("marker"), "{err}");
}

#[test]
fn import_rejects_a_bad_pubkey_field_and_writes_nothing() {
    use axum::extract::{Json, State};
    use keymanager_api::handlers::{import_keystores, AppState};
    use keymanager_api::types::ImportKeystoresRequest;
    use keymanager_api::types::ImportStatus;
    use keymanager_api::DoppelgangerLifecycle;
    use std::sync::atomic::AtomicBool;

    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let derived = hex::encode(sk.public_key().to_bytes());
    let json = encrypt_json(&sk, password);
    let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
    let missing = {
        let mut v = value.clone();
        v.as_object_mut().unwrap().remove("pubkey");
        v.to_string()
    };
    value["pubkey"] = serde_json::Value::String(format!("0x{derived}"));
    let prefixed = value.to_string();
    value["pubkey"] = serde_json::Value::String("0X".to_string() + &derived);
    let prefixed_upper = value.to_string();
    value["pubkey"] = serde_json::Value::String("ab".repeat(48));
    let mismatched = value.to_string();
    value["pubkey"] = serde_json::Value::String("zz".to_string());
    let not_hex = value.to_string();
    value["pubkey"] = serde_json::Value::String(derived.to_ascii_uppercase());
    let uppercase = value.to_string();

    let store = Arc::new(ValidatorStore::new([1u8; 20], 30_000_000));
    let vm: Arc<dyn keymanager_api::traits::ValidatorManager> =
        Arc::new(ValidatorManagerAdapter::new(Arc::clone(&store)));
    let monitor: Arc<dyn keymanager_api::traits::DoppelgangerMonitor> =
        Arc::new(DoppelgangerDisabledMonitor::new());
    let state = Arc::new(AppState {
        keystore_manager: Arc::new(adapter),
        slashing_protection: Arc::new(SlashingProtectionAdapter::new_in_free_window(
            Arc::new(SlashingDb::open_in_memory().unwrap()),
            [0u8; 32],
        )),
        validator_manager: Arc::clone(&vm),
        doppelganger: Arc::new(DoppelgangerLifecycle::new(std::time::Duration::ZERO, monitor, vm)),
        remote_key_manager: Arc::new(test_remote_adapter(create_empty_composite_signer(), None).0),
        config_manager: Arc::new(ValidatorConfigManagerAdapter::new(store)),
        exit_manager: None,
        allow_insecure_remote_signer: false,
        attesting_enabled: Arc::new(AtomicBool::new(true)),
        attesting_enabled_gauge: crate::metrics::RvcMetrics::for_test().attesting_enabled,
        last_set_attesting_enabled: std::sync::Mutex::new(None),
        import_keystores_rate: std::sync::Mutex::new(std::collections::HashMap::new()),
        remote_key_limits: Default::default(),
    });
    let response = block_on(import_keystores(
        State(state),
        axum::http::HeaderMap::new(),
        Json(ImportKeystoresRequest {
            keystores: vec![missing, prefixed, prefixed_upper, mismatched, not_hex, uppercase],
            passwords: vec![password.to_string(); 6],
            slashing_protection: None,
        }),
    ))
    .expect("batch import response");
    let Json(body) = response;
    assert_eq!(body.data.len(), 6);
    for item in &body.data {
        assert_eq!(item.status, ImportStatus::Error);
        assert!(item.message.contains("pubkey"), "{}", item.message);
        assert!(!item.message.contains(password), "{}", item.message);
        assert!(!item.message.contains("request_id"), "{}", item.message);
    }
    let names: Vec<String> = std::fs::read_dir(keystore_dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n != ".rvc.deleted_keys")
        .collect();
    assert!(names.is_empty(), "a rejected pubkey must write nothing, found {names:?}");
}

#[test]
fn import_keeps_a_multibyte_newline_password() {
    let password = "café\nsecond line\n";
    assert!(password.len() != password.chars().count());
    assert!(password.contains('\n'));
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    block_on(adapter.import_keystore(&encrypt_json(&sk, password), password)).expect("import");
    assert_eq!(std::fs::read(secret_file(keystore_dir.path(), &pk)).unwrap(), password.as_bytes());
}

#[test]
fn delete_retry_removes_a_leftover_secret() {
    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    block_on(adapter.import_keystore(&encrypt_json(&sk, password), password)).expect("import");
    assert!(composite.remove_local_key(&pk));
    let secret = secret_file(keystore_dir.path(), &pk);
    let json_path = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    std::fs::remove_file(&json_path).unwrap();
    assert!(secret.exists());
    assert!(
        !adapter.delete_keystore(&pk).unwrap(),
        "a retry of an absent key is not a fresh delete"
    );
    assert!(!secret.exists(), "the retry removes the leftover plaintext");
    assert!(!adapter.has_key(&pk));
    let denylist = crate::deletion_denylist::DeletionDenylist::load(keystore_dir.path())
        .expect("denylist reloads");
    assert!(denylist.contains(&pk), "a successful retry of an absent key is denylisted");
}

#[test]
fn import_accepts_a_password_at_the_boot_limit() {
    let password = "x".repeat(4096);
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    block_on(adapter.import_keystore(&encrypt_json(&sk, &password), &password)).expect("import");
    assert!(adapter.has_key(&pk));
    assert_eq!(std::fs::read(secret_file(keystore_dir.path(), &pk)).unwrap(), password.as_bytes());
}

#[test]
fn import_rejects_a_password_over_the_boot_limit() {
    let password = "x".repeat(4097);
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let json = encrypt_json(&sk, "short-password");
    let err = block_on(adapter.import_keystore(&json, &password))
        .expect_err("a password over 4096 bytes is rejected");
    let msg = err.to_string();
    assert!(msg.contains("exceeds 4096 bytes"), "{msg}");
    assert!(!msg.contains(&password), "{msg}");
    assert!(!secret_file(keystore_dir.path(), &pk).exists());
    let names: Vec<String> = std::fs::read_dir(keystore_dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n != ".rvc.deleted_keys")
        .collect();
    assert!(names.is_empty(), "an oversized password must write nothing, found {names:?}");
}

struct ClearRemoveFail;
impl Drop for ClearRemoveFail {
    fn drop(&mut self) {
        super::super::keystore::IMPORT_SECRET_REMOVE_FAILS.with(|flag| flag.set(false));
    }
}

fn arm_remove_fail() -> ClearRemoveFail {
    super::super::keystore::IMPORT_SECRET_REMOVE_FAILS.with(|flag| flag.set(true));
    ClearRemoveFail
}

#[test]
fn delete_reports_a_secret_removal_failure_and_keeps_the_key() {
    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    block_on(adapter.import_keystore(&encrypt_json(&sk, password), password)).expect("import");
    let secret = secret_file(keystore_dir.path(), &pk);
    let json_path = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    let _guard = arm_remove_fail();
    let err = adapter.delete_keystore(&pk).expect_err("secret removal must be reported");
    let msg = err.to_string();
    assert!(msg.contains("import password secret"), "{msg}");
    assert!(msg.contains("permission denied"), "{msg}");
    assert!(!msg.contains(password), "{msg}");
    assert!(
        !msg.contains(keystore_dir.path().to_str().expect("utf8 dir")),
        "a secret-removal error must not carry the directory path: {msg}"
    );
    assert!(adapter.has_key(&pk), "the key stays registered so DELETE can be retried");
    assert!(secret.exists(), "the plaintext remains when removal fails");
    assert!(!json_path.exists(), "the keystore was already removed");
}

#[cfg(unix)]
#[test]
fn delete_reports_a_staged_secret_removal_failure_and_keeps_the_key() {
    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    block_on(adapter.import_keystore(&encrypt_json(&sk, password), password)).expect("import");
    let partial = secret_file(keystore_dir.path(), &pk)
        .parent()
        .unwrap()
        .join(format!(".{}.1.2.keymanager-secret.partial", pubkey_hex(pk)));
    std::fs::create_dir(&partial).unwrap();
    std::fs::write(partial.join("body"), b"leftover-plaintext").unwrap();
    let json_path = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    let err = adapter.delete_keystore(&pk).expect_err("staged secret removal must be reported");
    let msg = err.to_string();
    assert!(msg.contains("staged import secret"), "{msg}");
    assert!(!msg.contains(password), "{msg}");
    assert!(adapter.has_key(&pk), "the key stays registered so DELETE can be retried");
    assert!(partial.is_dir(), "the staged secret remains when removal fails");
    assert!(!json_path.exists(), "the keystore was already removed");
}

#[test]
fn delete_reports_a_secret_removal_failure_when_the_key_is_not_registered() {
    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    block_on(adapter.import_keystore(&encrypt_json(&sk, password), password)).expect("import");
    assert!(composite.remove_local_key(&pk));
    let secret = secret_file(keystore_dir.path(), &pk);
    let json_path = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    std::fs::remove_file(&json_path).unwrap();
    let _guard = arm_remove_fail();
    let err = adapter.delete_keystore(&pk).expect_err("secret removal must be reported");
    let msg = err.to_string();
    assert!(msg.contains("import password secret"), "{msg}");
    assert!(msg.contains("permission denied"), "{msg}");
    assert!(!msg.contains(password), "{msg}");
    assert!(!adapter.has_key(&pk), "an unregistered key is not added back");
    assert!(secret.exists(), "the plaintext remains when removal fails");
}

#[test]
fn delete_fsyncs_the_secret_dir_when_a_staged_partial_cannot_be_removed() {
    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    block_on(adapter.import_keystore(&encrypt_json(&sk, password), password)).expect("import");
    let secret = secret_file(keystore_dir.path(), &pk);
    let partial =
        secret.parent().unwrap().join(format!(".{}.1.2.keymanager-secret.partial", pubkey_hex(pk)));
    std::fs::create_dir(&partial).unwrap();
    let _guard = fail_secrets_dir_sync_of_delete();
    let err = adapter.delete_keystore(&pk).expect_err("partial removal and fsync must be reported");
    let msg = err.to_string();
    assert!(msg.contains("staged import secret"), "{msg}");
    assert!(msg.contains(&secrets_dir_sync_error(keystore_dir.path())), "{msg}");
    assert!(!msg.contains(password), "{msg}");
    assert!(adapter.has_key(&pk), "the key stays registered so DELETE can be retried");
    assert!(!secret.exists(), "the final secret is unlinked before the directory fsync");
    assert!(partial.is_dir(), "the staged partial remains");
}

#[test]
fn delete_denylists_even_when_secret_removal_fails() {
    let password = "import-only-testpass";
    // Loaded key, final unlink fails. Not-registered key, final unlink fails.
    // Loaded key, staged partial cannot be removed. Loaded key, directory
    // fsync fails after the secret is unlinked. Final unlink fails and the
    // partial cleanup's fsync also fails. Denylist IO fails alone, and
    // together with the unlink.
    for case in [
        "loaded-unlink",
        "absent-unlink",
        "loaded-partial",
        "loaded-sync",
        "loaded-unlink-sync",
        "denylist-io",
        "both-io",
    ] {
        let keystore_dir = TempDir::new().unwrap();
        let (adapter, composite, _validators) = validators_backed_adapter(keystore_dir.path());
        let sk = SecretKey::generate();
        let pk = sk.public_key().to_bytes();
        block_on(adapter.import_keystore(&encrypt_json(&sk, password), password)).expect("import");
        let loaded = !case.starts_with("absent");
        if !loaded {
            assert!(composite.remove_local_key(&pk));
            let json_path = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
            std::fs::remove_file(&json_path).unwrap();
        }
        let secret = secret_file(keystore_dir.path(), &pk);
        struct ClearHooks;
        impl Drop for ClearHooks {
            fn drop(&mut self) {
                super::super::keystore::IMPORT_SECRET_REMOVE_FAILS.with(|flag| flag.set(false));
            }
        }
        let _guard = ClearHooks;
        let mut _sync_guard = None;
        let deny_path = keystore_dir.path().join(".rvc.deleted_keys");
        if case == "loaded-partial" {
            let partial = secret
                .parent()
                .unwrap()
                .join(format!(".{}.1.2.keymanager-secret.partial", pubkey_hex(pk)));
            std::fs::create_dir(&partial).unwrap();
        } else if case == "loaded-sync" {
            _sync_guard = Some(fail_secrets_dir_sync_of_delete());
        } else if case == "loaded-unlink-sync" {
            std::fs::write(
                secret
                    .parent()
                    .unwrap()
                    .join(format!(".{}.1.2.keymanager-secret.partial", pubkey_hex(pk))),
                b"leftover",
            )
            .unwrap();
            super::super::keystore::IMPORT_SECRET_REMOVE_FAILS.with(|flag| flag.set(true));
            _sync_guard = Some(fail_secrets_dir_sync_of_delete());
        } else if case == "denylist-io" || case == "both-io" {
            std::fs::remove_file(&deny_path).unwrap();
            std::fs::create_dir(&deny_path).unwrap();
            if case == "both-io" {
                super::super::keystore::IMPORT_SECRET_REMOVE_FAILS.with(|flag| flag.set(true));
            }
        } else {
            super::super::keystore::IMPORT_SECRET_REMOVE_FAILS.with(|flag| flag.set(true));
        }
        let err = adapter.delete_keystore(&pk).expect_err(case);
        let msg = err.to_string();
        assert!(!msg.contains(password), "{case}: {msg}");
        assert_eq!(adapter.has_key(&pk), loaded, "{case}");
        if case == "denylist-io" || case == "both-io" {
            assert!(msg.contains("deletion denylist"), "{case}: {msg}");
            assert_eq!(secret.exists(), case == "both-io", "{case}");
            if case == "both-io" {
                assert!(msg.contains("import password secret"), "{case}: {msg}");
            }
            continue;
        }
        let denylist = crate::deletion_denylist::DeletionDenylist::load(keystore_dir.path())
            .unwrap_or_else(|e| panic!("{case}: denylist reload: {e}"));
        assert!(denylist.contains(&pk), "{case}: denylist missing");
        if case.ends_with("-sync") {
            assert!(msg.contains(&secrets_dir_sync_error(keystore_dir.path())), "{case}: {msg}");
        }
        if case == "loaded-unlink-sync" {
            assert!(msg.contains("permission denied"), "{case}: {msg}");
            assert!(secret.exists(), "{case}");
            let partial = secret
                .parent()
                .unwrap()
                .join(format!(".{}.1.2.keymanager-secret.partial", pubkey_hex(pk)));
            assert!(!partial.exists(), "{case}: the partial was removed before the fsync");
        }
        if case == "loaded-unlink" {
            assert!(secret.exists(), "{case}");
            std::fs::write(keystore_dir.path().join("notes.json"), b"{}").unwrap();
            let config = crate::config::Config {
                keystore_path: keystore_dir.path().to_path_buf(),
                ..Default::default()
            };
            let booted = crate::config::ServiceBuilder::for_test(config)
                .build_key_manager_owned_filtered(Some(&denylist.snapshot()))
                .unwrap_or_else(|e| panic!("{case}: boot: {e}"));
            assert!(!booted.contains(&pk), "{case}: restart must skip the denylisted secret");
        }
    }
}

#[test]
fn import_reports_a_secret_dir_sync_failure_after_abandoning_the_staged_secret() {
    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let secrets = keystore_dir.path().join(".rvc.keymanager-secrets");
    std::fs::create_dir_all(&secrets).unwrap();
    std::fs::create_dir(secrets.join(pubkey_hex(pk))).unwrap();
    // Import runs on the blocking pool, so the counter has to be armed there.
    // No partial exists yet, so this path's first directory sync is
    // `abandon_staged` after the rename onto the occupied final path fails.
    adapter.set_during_blocking_hook(Arc::new(|| {
        super::super::keystore::IMPORT_SECRET_DIR_SYNC_CALLS.with(|slot| slot.set(0));
        super::super::keystore::IMPORT_SECRET_DIR_SYNC_FAIL_ON_CALL.with(|slot| slot.set(1));
    }));
    let err = block_on(adapter.import_keystore(&encrypt_json(&sk, password), password))
        .expect_err("rename and directory sync fail");
    let msg = err.to_string();
    assert!(msg.contains("rename import secret"), "{msg}");
    assert!(msg.contains("sync import secret directory"), "{msg}");
    assert!(!msg.contains(password), "{msg}");
    let staged: Vec<_> = std::fs::read_dir(&secrets)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains("keymanager-secret.partial"))
        .collect();
    assert!(staged.is_empty(), "abandon removes the staged secret before the fsync: {staged:?}");
    assert!(secrets.join(pubkey_hex(pk)).is_dir());
    assert!(!adapter.has_key(&pk));
}

#[test]
fn boot_during_import_sees_the_secret_before_the_keystore() {
    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let json = encrypt_json(&sk, password);
    std::fs::write(keystore_dir.path().join("notes.json"), b"{}").unwrap();
    let secret = secret_file(keystore_dir.path(), &pk);
    let json_path = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    let (boot_go_tx, boot_go_rx) = std::sync::mpsc::channel::<()>();
    let (boot_done_tx, boot_done_rx) = std::sync::mpsc::channel::<()>();
    let boot_go_tx = Arc::new(std::sync::Mutex::new(Some(boot_go_tx)));
    let boot_done_rx = Arc::new(std::sync::Mutex::new(boot_done_rx));
    let secret_hook = secret.clone();
    let json_hook = json_path.clone();
    adapter.set_after_secret_before_keystore_hook(Arc::new(move || {
        assert!(secret_hook.is_file(), "the secret is durable before the keystore");
        assert!(!json_hook.exists(), "the keystore is not renamed yet");
        let tx = boot_go_tx.lock().expect("boot gate").take().expect("boot gate once");
        tx.send(()).expect("boot thread is waiting");
        boot_done_rx.lock().expect("boot gate").recv().expect("boot finished");
    }));
    let boot_dir = keystore_dir.path().to_path_buf();
    let booted = std::thread::spawn(move || {
        boot_go_rx.recv().expect("import reached the secret");
        let config = crate::config::Config { keystore_path: boot_dir, ..Default::default() };
        let loaded = crate::config::ServiceBuilder::for_test(config)
            .build_key_manager()
            .expect("boot during import");
        boot_done_tx.send(()).expect("import is waiting");
        loaded
    });
    block_on(adapter.import_keystore(&json, password)).expect("import");
    let during = booted.join().expect("boot thread");
    assert!(
        !during.contains(&pk),
        "boot in the secret-before-keystore window does not load the key"
    );
    assert!(adapter.has_key(&pk));
    let config = crate::config::Config {
        keystore_path: keystore_dir.path().to_path_buf(),
        ..Default::default()
    };
    let after = crate::config::ServiceBuilder::for_test(config)
        .build_key_manager()
        .expect("boot after import");
    assert!(after.contains(&pk));
}

#[test]
fn delete_reports_a_secret_directory_sync_failure_and_keeps_the_key() {
    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    block_on(adapter.import_keystore(&encrypt_json(&sk, password), password)).expect("import");
    let _guard = fail_secrets_dir_sync_of_delete();
    let err = adapter.delete_keystore(&pk).expect_err("directory sync must be reported");
    let msg = err.to_string();
    assert!(msg.contains(&secrets_dir_sync_error(keystore_dir.path())), "{msg}");
    assert!(!msg.contains(password), "{msg}");
    assert!(adapter.has_key(&pk), "the key stays registered so DELETE can be retried");
}

#[test]
fn import_rejects_a_keystore_that_fails_validate() {
    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let mut value: serde_json::Value = serde_json::from_str(&encrypt_json(&sk, password)).unwrap();
    value["version"] = serde_json::json!(3);
    let err = block_on(adapter.import_keystore(&value.to_string(), password))
        .expect_err("version 3 is not a keystore this client can decrypt");
    let msg = err.to_string();
    assert!(msg.contains("invalid keystore"), "{msg}");
    assert!(!msg.contains(password), "{msg}");
    assert!(!secret_file(keystore_dir.path(), &pk).exists());
}

#[cfg(unix)]
#[test]
fn import_secret_is_private_and_lands_before_the_keystore() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let json_path = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    let partial = keystore_dir.path().join(format!("{}.json.partial", pubkey_hex(pk)));
    let secret = secret_file(keystore_dir.path(), &pk);
    let saw = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&saw);
    let secret_hook = secret.clone();
    let json_hook = json_path.clone();
    let partial_hook = partial.clone();
    let keystore_hook = keystore_dir.path().to_path_buf();
    adapter.set_after_secret_before_keystore_hook(Arc::new(move || {
        let file_mode =
            std::fs::symlink_metadata(&secret_hook).unwrap().permissions().mode() & 0o777;
        let dir_mode =
            std::fs::symlink_metadata(secret_hook.parent().unwrap()).unwrap().permissions().mode()
                & 0o777;
        let staged_outside = std::fs::read_dir(&keystore_hook).unwrap().flatten().any(|entry| {
            entry.file_name().to_string_lossy().ends_with(".keymanager-secret.partial")
        });
        flag.store(
            secret_hook.is_file()
                && file_mode == 0o600
                && dir_mode == 0o700
                && !json_hook.exists()
                && !partial_hook.exists()
                && !staged_outside,
            Ordering::SeqCst,
        );
    }));
    let json = encrypt_json(&sk, password);
    block_on(adapter.import_keystore(&json, password)).expect("import");
    assert!(saw.load(Ordering::SeqCst), "the secret must be durable before the keystore is staged");
    assert_eq!(std::fs::read(&secret).unwrap(), password.as_bytes());
    assert_eq!(std::fs::symlink_metadata(&secret).unwrap().permissions().mode() & 0o777, 0o600);
}

#[tracing_test::traced_test]
#[test]
fn failed_import_reports_a_secret_directory_sync_failure() {
    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    adapter.fail_after_keystore_rename();
    adapter.set_before_discard_hook(Arc::new(|| {
        super::super::keystore::IMPORT_SECRET_DIR_SYNC_FAILS.with(|flag| flag.set(true));
    }));
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let err = block_on(adapter.import_keystore(&encrypt_json(&sk, password), password))
        .expect_err("injected failure");
    assert!(err.to_string().contains("injected publish failure"), "{err}");
    assert!(!err.to_string().contains(password), "{err}");
    assert!(logs_contain("sync import secret directory"));
    assert!(logs_contain("failed to remove an import password secret after a failed import"));
    assert!(!logs_contain(password));
    assert!(!keystore_dir.path().join(format!("{}.json", pubkey_hex(pk))).exists());
    assert!(!secret_file(keystore_dir.path(), &pk).exists());
}

#[test]
fn fail_after_keystore_rename_removes_the_secret() {
    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    adapter.fail_after_keystore_rename();
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let json = encrypt_json(&sk, password);
    let err = block_on(adapter.import_keystore(&json, password)).expect_err("injected failure");
    assert!(err.to_string().contains("injected publish failure"), "{err}");
    assert!(!keystore_dir.path().join(format!("{}.json", pubkey_hex(pk))).exists());
    assert!(!secret_file(keystore_dir.path(), &pk).exists());
}

#[test]
fn delete_removes_the_secret_and_reimport_writes_a_fresh_one() {
    let first = "import-only-testpass";
    let second = "reimport-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    block_on(adapter.import_keystore(&encrypt_json(&sk, first), first)).expect("import");
    let secret = secret_file(keystore_dir.path(), &pk);
    assert_eq!(std::fs::read(&secret).unwrap(), first.as_bytes());
    assert!(adapter.delete_keystore(&pk).unwrap());
    assert!(!secret.exists(), "DELETE removes the secret before the denylist");
    block_on(adapter.import_keystore(&encrypt_json(&sk, second), second)).expect("reimport");
    assert_eq!(std::fs::read(&secret).unwrap(), second.as_bytes());
}

#[test]
fn duplicate_import_keeps_the_original_secret() {
    let first = "import-only-testpass";
    let second = "reimport-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    block_on(adapter.import_keystore(&encrypt_json(&sk, first), first)).expect("import");
    let err = block_on(adapter.import_keystore(&encrypt_json(&sk, second), second))
        .expect_err("duplicate");
    assert!(matches!(err, ImportKeystoreError::Duplicate), "{err}");
    assert_eq!(std::fs::read(secret_file(keystore_dir.path(), &pk)).unwrap(), first.as_bytes());
}

#[cfg(unix)]
#[test]
fn import_refuses_a_secret_directory_symlink() {
    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    std::os::unix::fs::symlink(outside.path(), keystore_dir.path().join(".rvc.keymanager-secrets"))
        .unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let err = block_on(adapter.import_keystore(&encrypt_json(&sk, password), password))
        .expect_err("symlink secrets dir");
    let message = err.to_string();
    assert!(message.contains("escapes"), "{message}");
    assert!(!message.contains(password), "{message}");
    let outside_names: Vec<_> = std::fs::read_dir(outside.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(outside_names.is_empty(), "the secret must not be written outside: {outside_names:?}");
}

#[cfg(unix)]
#[test]
fn import_forces_0700_on_an_existing_secrets_directory() {
    use std::os::unix::fs::PermissionsExt;

    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let secrets = keystore_dir.path().join(".rvc.keymanager-secrets");
    std::fs::create_dir(&secrets).unwrap();
    let mut perms = std::fs::metadata(&secrets).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&secrets, perms).unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    block_on(adapter.import_keystore(&encrypt_json(&sk, password), password)).expect("import");
    let mode = std::fs::symlink_metadata(&secrets).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "an existing secrets directory is tightened to 0700");
}

fn keystore_document(pubkey: &Pubkey, uppercase: bool) -> String {
    let mut hex_key = hex::encode(pubkey);
    if uppercase {
        hex_key.make_ascii_uppercase();
    }
    format!(r#"{{"pubkey":"{hex_key}"}}"#)
}

fn neighbour_pubkey(pubkey: &Pubkey, index: usize) -> Pubkey {
    let mut bytes = *pubkey;
    bytes[index] ^= 0xff;
    bytes
}

fn write_named_keystore(dir: &std::path::Path, name: &str, pubkey: &Pubkey, uppercase: bool) {
    std::fs::write(dir.join(name), keystore_document(pubkey, uppercase)).unwrap();
}

fn write_secret_bytes(dir: &std::path::Path, pubkey: &Pubkey, bytes: &[u8]) {
    let secrets = dir.join(".rvc.keymanager-secrets");
    std::fs::create_dir_all(&secrets).unwrap();
    std::fs::write(secrets.join(pubkey_hex(pubkey)), bytes).unwrap();
}

fn write_sidecars(dir: &std::path::Path, pubkey: &Pubkey) {
    let hex_key = pubkey_hex(pubkey);
    std::fs::write(import_meta_path(dir, pubkey), b"{}").unwrap();
    std::fs::write(dir.join(format!("{hex_key}.import_meta.json.partial")), b"{}").unwrap();
    std::fs::write(dir.join(format!("{hex_key}.import_meta.json.removing.1")), b"{}").unwrap();
}

fn sidecar_paths(dir: &std::path::Path, pubkey: &Pubkey) -> [std::path::PathBuf; 3] {
    let hex_key = pubkey_hex(pubkey);
    [
        import_meta_path(dir, pubkey),
        dir.join(format!("{hex_key}.import_meta.json.partial")),
        dir.join(format!("{hex_key}.import_meta.json.removing.1")),
    ]
}

fn reloaded_denylist(dir: &std::path::Path) -> crate::deletion_denylist::DeletionDenylist {
    crate::deletion_denylist::DeletionDenylist::load(dir).expect("denylist reloads")
}

struct ClearKeystoreUnlinkFail;
impl Drop for ClearKeystoreUnlinkFail {
    fn drop(&mut self) {
        super::super::keystore::KEYSTORE_UNLINK_FAILS.with(|flag| flag.set(false));
    }
}

fn arm_keystore_unlink_fail() -> ClearKeystoreUnlinkFail {
    super::super::keystore::KEYSTORE_UNLINK_FAILS.with(|flag| flag.set(true));
    ClearKeystoreUnlinkFail
}

#[test]
fn delete_not_loaded_key_removes_its_keystore_and_reports_deleted() {
    let cases = [("canonical", false), ("validator1.json", true), ("decoy-name", false)];
    for (case, uppercase) in cases {
        let keystore_dir = TempDir::new().unwrap();
        let (adapter, composite, _validators) = validators_backed_adapter(keystore_dir.path());
        let sk = SecretKey::generate();
        let pk = sk.public_key().to_bytes();
        let other = test_pubkey(0xAB);
        assert!(!composite.has_local_key(&pk));
        let target_name = match case {
            "canonical" => format!("{}.json", pubkey_hex(pk)),
            "validator1.json" | "decoy-name" => "validator1.json".to_string(),
            other => panic!("unknown case {other}"),
        };
        if case == "decoy-name" {
            // The canonical filename belongs to a different key. Matching is
            // the pubkey inside the JSON, not the file name.
            write_named_keystore(
                keystore_dir.path(),
                &format!("{}.json", pubkey_hex(pk)),
                &other,
                false,
            );
        }
        write_named_keystore(keystore_dir.path(), &target_name, &pk, uppercase);
        let neighbor_name = format!("neighbor-{}-extra.json", hex::encode(pk));
        write_named_keystore(keystore_dir.path(), &neighbor_name, &other, false);
        write_secret_bytes(keystore_dir.path(), &pk, b"secret-material");
        write_secret_bytes(keystore_dir.path(), &other, b"other-secret");
        write_sidecars(keystore_dir.path(), &pk);
        write_sidecars(keystore_dir.path(), &other);

        let removed = adapter.delete_keystore(&pk).expect(case);
        assert!(removed, "{case}");
        assert!(!keystore_dir.path().join(&target_name).exists(), "{case}");
        assert!(!secret_file(keystore_dir.path(), &pk).exists(), "{case}");
        for path in sidecar_paths(keystore_dir.path(), &pk) {
            assert!(!path.exists(), "{case}: {}", path.display());
        }
        assert!(keystore_dir.path().join(&neighbor_name).exists(), "{case}");
        assert!(secret_file(keystore_dir.path(), &other).exists(), "{case}");
        for path in sidecar_paths(keystore_dir.path(), &other) {
            assert!(path.exists(), "{case}: {}", path.display());
        }
        if case == "decoy-name" {
            assert!(
                keystore_dir.path().join(format!("{}.json", pubkey_hex(pk))).exists(),
                "a canonical name whose JSON pubkey is a different key survives"
            );
        }
        let denylist = reloaded_denylist(keystore_dir.path());
        assert!(denylist.contains(&pk), "{case}");
        assert!(!denylist.contains(&other), "{case}");
        assert!(!adapter.has_key(&pk));
    }
}

#[test]
fn delete_removes_each_copy_of_a_keystore_also_with_a_prefixed_pubkey() {
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let pk = SecretKey::generate().public_key().to_bytes();
    let copies = [("bare", ""), ("lower", "0x"), ("upper", "0X")].map(|(name, prefix)| {
        let path = keystore_dir.path().join(format!("{name}.json"));
        std::fs::write(&path, format!(r#"{{"pubkey":"{prefix}{}"}}"#, hex::encode(pk))).unwrap();
        path
    });
    // A list of pubkeys is not a keystore.
    let list = keystore_dir.path().join("pubkeys.json");
    std::fs::write(&list, format!(r#"["{}"]"#, hex::encode(pk))).unwrap();

    assert!(adapter.delete_keystore(&pk).expect("delete"));
    for path in copies {
        assert!(!path.exists(), "{}", path.display());
    }
    assert!(list.exists());
}

#[test]
fn delete_not_loaded_key_leaves_last_byte_first_byte_and_description_neighbours() {
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    assert!(!composite.has_local_key(&pk));
    let last = neighbour_pubkey(&pk, 47);
    let first = neighbour_pubkey(&pk, 0);
    let described = test_pubkey(0xCD);
    assert_ne!(last[47], pk[47]);
    assert_eq!(&last[..47], &pk[..47]);
    assert_ne!(first[0], pk[0]);
    assert_eq!(&first[1..], &pk[1..]);
    assert_ne!(described, pk);
    assert_ne!(last, first);

    let target_name = format!("{}.json", pubkey_hex(pk));
    write_named_keystore(keystore_dir.path(), &target_name, &pk, false);
    write_named_keystore(keystore_dir.path(), "last-byte.json", &last, false);
    write_named_keystore(keystore_dir.path(), "first-byte.json", &first, false);
    let target_hex = hex::encode(pk);
    let described_body =
        format!(r#"{{"pubkey":"{}","description":"backup {target_hex}"}}"#, hex::encode(described));
    assert!(described_body.contains(&target_hex));
    std::fs::write(keystore_dir.path().join("described.json"), &described_body).unwrap();
    for key in [&pk, &last, &first, &described] {
        write_secret_bytes(keystore_dir.path(), key, b"secret-material");
        write_sidecars(keystore_dir.path(), key);
    }

    let removed = adapter.delete_keystore(&pk).expect("delete");
    assert!(removed);
    assert!(!keystore_dir.path().join(&target_name).exists());
    assert!(!secret_file(keystore_dir.path(), &pk).exists());
    for path in sidecar_paths(keystore_dir.path(), &pk) {
        assert!(!path.exists(), "{}", path.display());
    }
    for name in ["last-byte.json", "first-byte.json", "described.json"] {
        assert!(keystore_dir.path().join(name).exists(), "{name} must survive");
    }
    for key in [&last, &first, &described] {
        assert!(secret_file(keystore_dir.path(), key).exists());
        for path in sidecar_paths(keystore_dir.path(), key) {
            assert!(path.exists(), "{}", path.display());
        }
    }
    let denylist = reloaded_denylist(keystore_dir.path());
    assert!(denylist.contains(&pk));
    assert!(!denylist.contains(&last));
    assert!(!denylist.contains(&first));
    assert!(!denylist.contains(&described));
}

#[test]
fn delete_not_loaded_key_writes_denylist_when_secret_removal_fails() {
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    assert!(!composite.has_local_key(&pk));
    let json_path = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    write_named_keystore(
        keystore_dir.path(),
        json_path.file_name().unwrap().to_str().unwrap(),
        &pk,
        false,
    );
    write_secret_bytes(keystore_dir.path(), &pk, b"secret-material");
    write_sidecars(keystore_dir.path(), &pk);
    let secret = secret_file(keystore_dir.path(), &pk);

    let _guard = arm_remove_fail();
    let err = adapter.delete_keystore(&pk).expect_err("secret removal must be reported");
    assert!(matches!(err, keymanager_api::traits::DeleteKeystoreError::Io(_)), "{err}");
    assert!(!err.to_string().contains("secret-material"), "{err}");
    assert!(!json_path.exists(), "the keystore is unlinked before the secret step");
    assert!(secret.exists(), "the secret remains when removal fails");
    for path in sidecar_paths(keystore_dir.path(), &pk) {
        assert!(path.exists(), "sidecars wait for a successful secret removal: {}", path.display());
    }
    assert!(reloaded_denylist(keystore_dir.path()).contains(&pk));
    drop(_guard);

    let retry = adapter.delete_keystore(&pk).expect("retry");
    assert!(!retry, "a retry that only removes a leftover secret is not a fresh delete");
    assert!(!secret.exists());
    for path in sidecar_paths(keystore_dir.path(), &pk) {
        assert!(!path.exists(), "{}", path.display());
    }
    assert!(reloaded_denylist(keystore_dir.path()).contains(&pk));
}

#[test]
fn delete_not_loaded_key_unlink_failure_returns_before_the_denylist() {
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let json_path = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    write_named_keystore(
        keystore_dir.path(),
        json_path.file_name().unwrap().to_str().unwrap(),
        &pk,
        false,
    );
    write_secret_bytes(keystore_dir.path(), &pk, b"secret-material");
    write_sidecars(keystore_dir.path(), &pk);
    let _guard = arm_keystore_unlink_fail();
    let err = adapter.delete_keystore(&pk).expect_err("unlink failure");
    assert!(matches!(err, keymanager_api::traits::DeleteKeystoreError::Io(_)), "{err}");
    let message = err.to_string();
    assert!(!message.contains(keystore_dir.path().to_str().unwrap()), "{message}");
    assert!(!message.contains("secret-material"), "{message}");
    assert!(json_path.exists(), "the keystore file remains");
    assert!(secret_file(keystore_dir.path(), &pk).exists());
    for path in sidecar_paths(keystore_dir.path(), &pk) {
        assert!(path.exists(), "{}", path.display());
    }
    assert!(!reloaded_denylist(keystore_dir.path()).contains(&pk));
}

#[cfg(unix)]
#[test]
fn delete_skips_a_keystore_symlink_that_resolves_outside_the_directory() {
    let keystore_dir = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let outside_file = outside.path().join("outside.json");
    std::fs::write(&outside_file, keystore_document(&pk, false)).unwrap();
    let link = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    std::os::unix::fs::symlink(&outside_file, &link).unwrap();
    let removed = adapter.delete_keystore(&pk).expect("symlink is skipped");
    assert!(!removed, "a symlink outside keystore_path is not a removed keystore");
    assert!(link.exists(), "the symlink stays");
    assert!(outside_file.exists(), "the outside file stays");
    assert_eq!(std::fs::read(&outside_file).unwrap(), keystore_document(&pk, false).as_bytes());
}

/// Where a test swaps the keystore directory for a symlink.
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
enum Swap {
    /// To another directory, before DELETE lists the opened directory.
    BeforeList,
    /// To another directory, before DELETE reads the first candidate.
    BeforeRead,
    /// To a directory that DELETE cannot open by its path, before the list.
    ToLocked,
}

/// Each entry under `dir`, by its relative path: kind, mode, and the bytes or
/// the link text. Links are not followed.
#[cfg(unix)]
fn tree_snapshot(dir: &std::path::Path) -> std::collections::BTreeMap<String, (u32, Vec<u8>)> {
    use std::os::unix::fs::MetadataExt;
    let mut out = std::collections::BTreeMap::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            let body = if meta.file_type().is_symlink() {
                std::fs::read_link(&path).unwrap().into_os_string().into_encoded_bytes()
            } else if meta.is_dir() {
                pending.push(path.clone());
                Vec::new()
            } else {
                std::fs::read(&path).unwrap()
            };
            let key = path.strip_prefix(dir).unwrap().display().to_string();
            out.insert(key, (meta.mode(), body));
        }
    }
    out
}

/// The keystore directory becomes a symlink while a DELETE runs. DELETE
/// lists, reads, unlinks, and fsyncs only in the directory that it opened,
/// and writes the denylist entry there. The other directory, and each file
/// that its symlinks name, does not change.
#[cfg(unix)]
#[test]
fn delete_touches_only_the_directory_that_it_opened() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    for swap in [Swap::BeforeList, Swap::BeforeRead, Swap::ToLocked] {
        let parent = TempDir::new().unwrap();
        let path = |name: &str| parent.path().join(name);
        let (keys, moved, other, victim) =
            (path("keys"), path("moved"), path("other"), path("victim"));
        for dir in [&keys, &other, &victim] {
            std::fs::create_dir(dir).unwrap();
        }
        let (adapter, _composite, _validators) = validators_backed_adapter(&keys);
        let pk = SecretKey::generate().public_key().to_bytes();
        let decoy = neighbour_pubkey(&pk, 0);
        let hex_key = pubkey_hex(pk);

        // The opened directory: two keystores of the key (a file and a link),
        // a decoy keystore, an absolute link, and the leftovers of the key.
        write_named_keystore(&keys, "a.json", &decoy, false);
        write_named_keystore(&keys, "b.json", &pk, false);
        write_named_keystore(&keys, "store.txt", &pk, false);
        symlink("store.txt", keys.join("link.json")).unwrap();
        write_named_keystore(&keys, "abs-target.txt", &decoy, false);
        symlink(keys.join("abs-target.txt"), keys.join("abs.json")).unwrap();
        write_secret_bytes(&keys, &pk, b"secret-material");
        let staged_secret = format!(".{hex_key}.1.2.keymanager-secret.partial");
        std::fs::write(keys.join(".rvc.keymanager-secrets").join(&staged_secret), b"s").unwrap();
        write_sidecars(&keys, &pk);
        write_named_keystore(&keys, &format!("{hex_key}.json.partial"), &pk, false);

        // The other directory: the same leftovers, and links to the victim.
        std::fs::write(victim.join("validators.toml"), b"[defaults]\n").unwrap();
        std::fs::set_permissions(victim.join("validators.toml"), PermissionsExt::from_mode(0o644))
            .unwrap();
        write_secret_bytes(&victim, &pk, b"victim-secret");
        symlink(victim.join("validators.toml"), other.join(".rvc.deleted_keys")).unwrap();
        symlink(victim.join(".rvc.keymanager-secrets"), other.join(".rvc.keymanager-secrets"))
            .unwrap();
        write_sidecars(&other, &pk);
        write_named_keystore(&other, &format!("{hex_key}.json.partial"), &pk, false);
        write_named_keystore(&other, "abs-target.txt", &pk, false);
        match swap {
            Swap::BeforeList => write_named_keystore(&other, "c.json", &pk, false),
            Swap::BeforeRead | Swap::ToLocked => {
                for name in ["a.json", "b.json", "store.txt"] {
                    write_named_keystore(&other, name, &pk, false);
                }
                symlink("store.txt", other.join("link.json")).unwrap();
            }
        }
        let locked = path("locked");
        std::fs::create_dir(&locked).unwrap();
        let before = (tree_snapshot(&other), tree_snapshot(&victim));

        let to = if matches!(swap, Swap::ToLocked) { locked.clone() } else { other.clone() };
        let (from, aside) = (keys.clone(), moved.clone());
        let lock = locked.clone();
        let hook: Box<dyn FnOnce()> = Box::new(move || {
            std::fs::rename(&from, &aside).unwrap();
            symlink(&to, &from).unwrap();
            set_mode(&lock, 0o000);
        });
        let slot = match swap {
            Swap::BeforeList | Swap::ToLocked => &super::super::keystore::BEFORE_KEYSTORE_LIST,
            Swap::BeforeRead => &super::super::keystore::BEFORE_KEYSTORE_READ,
        };
        slot.with(|slot| *slot.borrow_mut() = Some(hook));

        let result = adapter.delete_keystore(&pk);
        set_mode(&locked, 0o700);
        assert!(matches!(result, Ok(true)), "{swap:?}: {result:?}");
        assert_eq!((tree_snapshot(&other), tree_snapshot(&victim)), before, "{swap:?}");
        assert!(tree_snapshot(&locked).is_empty(), "{swap:?}");

        for name in ["b.json", "link.json"] {
            assert!(std::fs::symlink_metadata(moved.join(name)).is_err(), "{swap:?}: {name}");
        }
        for name in ["a.json", "store.txt", "abs.json", "abs-target.txt"] {
            assert!(std::fs::symlink_metadata(moved.join(name)).is_ok(), "{swap:?}: {name}");
        }
        assert!(!secret_file(&moved, &pk).exists(), "{swap:?}");
        assert!(!moved.join(".rvc.keymanager-secrets").join(&staged_secret).exists(), "{swap:?}");
        for leftover in sidecar_paths(&moved, &pk) {
            assert!(!leftover.exists(), "{swap:?}: {}", leftover.display());
        }
        assert!(!moved.join(format!("{hex_key}.json.partial")).exists(), "{swap:?}");
        let denylist = moved.join(".rvc.deleted_keys");
        let meta = std::fs::symlink_metadata(&denylist).expect("the entry is in the opened dir");
        assert!(meta.is_file(), "{swap:?}");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{swap:?}");
        assert!(reloaded_denylist(&moved).contains(&pk), "{swap:?}");
    }
}

/// DELETE follows a keystore link only by a relative path inside the
/// directory. An absolute link, a link through `..`, and a link to a link
/// stay, also when the file that they name holds the key.
#[cfg(unix)]
#[test]
#[tracing_test::traced_test]
fn delete_leaves_a_keystore_link_that_is_not_a_relative_path_inside() {
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let pk = SecretKey::generate().public_key().to_bytes();
    let dir = keystore_dir.path();
    write_named_keystore(dir, "store.txt", &pk, false);
    let dir_name = dir.file_name().unwrap().to_str().unwrap();
    std::os::unix::fs::symlink(dir.join("store.txt"), dir.join("abs.json")).unwrap();
    std::os::unix::fs::symlink(format!("../{dir_name}/store.txt"), dir.join("up.json")).unwrap();
    std::os::unix::fs::symlink("abs.json", dir.join("chain.json")).unwrap();

    assert!(!adapter.delete_keystore(&pk).expect("delete"));
    for name in ["abs.json", "up.json", "chain.json"] {
        assert!(std::fs::symlink_metadata(dir.join(name)).is_ok(), "{name}");
        assert!(logs_contain(name), "{name}");
    }
    assert!(logs_contain("DELETE skips a keystore link that is not a relative path inside"));
    assert!(dir.join("store.txt").exists());
}

/// `.rvc.keymanager-secrets` and `.rvc.deleted_keys` are opened with
/// `O_NOFOLLOW`. A symlink at either name fails the DELETE, and DELETE
/// removes, writes, or chmods nothing through it.
#[cfg(unix)]
#[test]
fn delete_does_not_follow_a_symlinked_secrets_dir_or_denylist() {
    for linked in [".rvc.keymanager-secrets", ".rvc.deleted_keys"] {
        let keystore_dir = TempDir::new().unwrap();
        let victim = TempDir::new().unwrap();
        let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
        let pk = SecretKey::generate().public_key().to_bytes();
        write_named_keystore(keystore_dir.path(), "k.json", &pk, false);
        write_secret_bytes(victim.path(), &pk, b"victim-secret");
        std::fs::write(victim.path().join("validators.toml"), b"[defaults]\n").unwrap();
        set_mode(&victim.path().join("validators.toml"), 0o644);
        let target = match linked {
            ".rvc.keymanager-secrets" => victim.path().join(".rvc.keymanager-secrets"),
            _ => victim.path().join("validators.toml"),
        };
        std::os::unix::fs::symlink(&target, keystore_dir.path().join(linked)).unwrap();
        let before = tree_snapshot(victim.path());

        let err = adapter.delete_keystore(&pk).expect_err(linked);
        assert!(matches!(err, keymanager_api::traits::DeleteKeystoreError::Io(_)), "{err}");
        assert_eq!(tree_snapshot(victim.path()), before, "{linked}");
        assert!(!keystore_dir.path().join("k.json").exists(), "{linked}");
    }
}

/// Boot loads a `*.json` link to a file in the directory. DELETE removes the
/// link and keeps the file that it points to.
#[cfg(unix)]
#[test]
fn delete_removes_an_inward_keystore_symlink_and_keeps_its_target() {
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let pk = SecretKey::generate().public_key().to_bytes();
    let target = keystore_dir.path().join("store.txt");
    std::fs::write(&target, keystore_document(&pk, false)).unwrap();
    let link = keystore_dir.path().join("linked.json");
    std::os::unix::fs::symlink("store.txt", &link).unwrap();

    assert!(adapter.delete_keystore(&pk).expect("delete"));
    assert!(std::fs::symlink_metadata(&link).is_err(), "the link is removed");
    assert_eq!(std::fs::read(&target).unwrap(), keystore_document(&pk, false).as_bytes());
}

/// A staged `0x<pk>.json.partial` holds the key material of an import that
/// stopped before its rename. DELETE removes it with the sidecars.
#[test]
fn delete_removes_a_staged_keystore_partial() {
    for loaded in [false, true] {
        let keystore_dir = TempDir::new().unwrap();
        let (adapter, composite, _validators) = validators_backed_adapter(keystore_dir.path());
        let sk = SecretKey::generate();
        let pk = sk.public_key().to_bytes();
        if loaded {
            composite.add_local_key(sk);
        }
        let other = SecretKey::generate().public_key().to_bytes();
        for key in [&pk, &other] {
            let staged = format!("{}.json.partial", pubkey_hex(key));
            write_named_keystore(keystore_dir.path(), &staged, key, false);
        }

        adapter.delete_keystore(&pk).expect("delete");
        let staged = keystore_dir.path().join(format!("{}.json.partial", pubkey_hex(pk)));
        assert!(!staged.exists(), "loaded={loaded}");
        let kept = keystore_dir.path().join(format!("{}.json.partial", pubkey_hex(other)));
        assert!(kept.exists(), "another key's partial stays: loaded={loaded}");
    }
}

/// The sidecars and the staged keystore go before the denylist write. A
/// failed denylist write thus leaves none of them.
#[test]
fn delete_removes_the_sidecars_before_a_failed_denylist_write() {
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let pk = SecretKey::generate().public_key().to_bytes();
    let staged = keystore_dir.path().join(format!("{}.json.partial", pubkey_hex(pk)));
    write_named_keystore(keystore_dir.path(), &format!("{}.json", pubkey_hex(pk)), &pk, false);
    std::fs::write(&staged, keystore_document(&pk, false)).unwrap();
    write_secret_bytes(keystore_dir.path(), &pk, b"secret-material");
    write_sidecars(keystore_dir.path(), &pk);
    let denylist = keystore_dir.path().join(".rvc.deleted_keys");
    let _ = std::fs::remove_file(&denylist);
    std::fs::create_dir(&denylist).unwrap();

    let err = adapter.delete_keystore(&pk).expect_err("the denylist write fails");
    assert!(matches!(err, keymanager_api::traits::DeleteKeystoreError::Io(_)), "{err}");
    assert!(!secret_file(keystore_dir.path(), &pk).exists());
    for path in sidecar_paths(keystore_dir.path(), &pk) {
        assert!(!path.exists(), "{}", path.display());
    }
    assert!(!staged.exists());
}

/// A sidecar that DELETE cannot remove stays, and DELETE logs its name.
#[test]
#[tracing_test::traced_test]
fn delete_logs_a_sidecar_that_it_cannot_remove() {
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let pk = SecretKey::generate().public_key().to_bytes();
    let hex_key = pubkey_hex(pk);
    let names = [
        format!("{hex_key}.import_meta.json"),
        format!("{hex_key}.import_meta.json.partial"),
        format!("{hex_key}.import_meta.json.removing.1"),
        format!("{hex_key}.json.partial"),
    ];
    for name in &names {
        let blocked = keystore_dir.path().join(name);
        std::fs::create_dir(&blocked).unwrap();
        std::fs::write(blocked.join("entry"), b"x").unwrap();
    }

    adapter.delete_keystore(&pk).expect("sidecar removal is best effort");
    assert!(reloaded_denylist(keystore_dir.path()).contains(&pk));
    for name in &names {
        assert!(keystore_dir.path().join(name).exists(), "{name}");
        assert!(logs_contain(name), "{name}");
    }
    assert!(logs_contain("DELETE cannot remove a leftover file of the key"));
}

struct RestoreDirPerms(std::path::PathBuf);

impl Drop for RestoreDirPerms {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(&self.0) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = std::fs::set_permissions(&self.0, perms);
        }
    }
}

fn reset_dir_sync_calls() {
    super::super::keystore::IMPORT_SECRET_DIR_SYNC_CALLS.with(|slot| slot.set(0));
}

fn dir_sync_calls() -> u32 {
    super::super::keystore::IMPORT_SECRET_DIR_SYNC_CALLS.with(|slot| slot.get())
}

struct ClearSyncFailOnCall;
impl Drop for ClearSyncFailOnCall {
    fn drop(&mut self) {
        super::super::keystore::IMPORT_SECRET_DIR_SYNC_FAIL_ON_CALL.with(|slot| slot.set(0));
    }
}

/// DELETE syncs the keystore directory first and the secrets directory second.
fn fail_secrets_dir_sync_of_delete() -> ClearSyncFailOnCall {
    reset_dir_sync_calls();
    super::super::keystore::IMPORT_SECRET_DIR_SYNC_FAIL_ON_CALL.with(|slot| slot.set(2));
    ClearSyncFailOnCall
}

fn secrets_dir_sync_error(keystore_dir: &std::path::Path) -> String {
    let secrets_dir = keystore_dir.join(crate::config::Config::IMPORT_SECRETS_DIR);
    format!("sync import secret directory {} failed", secrets_dir.display())
}

#[test]
fn delete_fsyncs_the_keystore_directory() {
    let password = "import-only-testpass";
    // The keystore-dir sync on every DELETE, including one that has nothing left
    // to unlink, then the secrets-dir sync when a secret is removed.
    for (case, expected) in
        [("imported", 2), ("keystore-only", 1), ("not-loaded", 2), ("nothing-left", 1)]
    {
        let keystore_dir = TempDir::new().unwrap();
        let (adapter, composite, _validators) = validators_backed_adapter(keystore_dir.path());
        let sk = SecretKey::generate();
        let pk = sk.public_key().to_bytes();
        block_on(adapter.import_keystore(&encrypt_json(&sk, password), password)).expect("import");
        let json_path = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
        let secret = secret_file(keystore_dir.path(), &pk);
        match case {
            "keystore-only" => std::fs::remove_file(&secret).unwrap(),
            "not-loaded" => assert!(composite.remove_local_key(&pk)),
            "nothing-left" => {
                std::fs::remove_file(&secret).unwrap();
                std::fs::remove_file(&json_path).unwrap();
            }
            _ => {}
        }
        reset_dir_sync_calls();
        assert!(adapter.delete_keystore(&pk).expect(case), "{case}");
        assert_eq!(dir_sync_calls(), expected, "{case}");
        assert!(!json_path.exists(), "{case}");
        assert!(!secret.exists(), "{case}");
        assert!(reloaded_denylist(keystore_dir.path()).contains(&pk), "{case}");
        assert!(!adapter.has_key(&pk), "{case}");
    }
}

/// A failed fsync can let a power loss bring back the keystore. Its secret, its
/// sidecars and its denylist entry must then be there too.
#[test]
fn delete_stops_before_the_next_unlinks_when_the_keystore_dir_sync_fails() {
    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    block_on(adapter.import_keystore(&encrypt_json(&sk, password), password)).expect("import");
    let json_path = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
    let secret = secret_file(keystore_dir.path(), &pk);
    let sidecars = [
        import_meta_path(keystore_dir.path(), &pk),
        keystore_dir.path().join(format!("{}.import_meta.json.partial", pubkey_hex(pk))),
        keystore_dir.path().join(format!("{}.import_meta.json.removing.0", pubkey_hex(pk))),
    ];
    for sidecar in &sidecars {
        std::fs::write(sidecar, b"{}").unwrap();
    }
    let _guard = ClearSyncFailOnCall;
    reset_dir_sync_calls();
    super::super::keystore::IMPORT_SECRET_DIR_SYNC_FAIL_ON_CALL.with(|slot| slot.set(1));
    let err = adapter.delete_keystore(&pk).expect_err("the keystore directory sync is reported");
    let msg = err.to_string();
    assert!(msg.contains("sync keystore directory"), "{msg}");
    let synced = format!("sync import secret directory {} failed", keystore_dir.path().display());
    assert!(msg.contains(&synced), "{msg}");
    assert!(!msg.contains(password), "{msg}");
    assert_eq!(dir_sync_calls(), 1, "no step after the failed fsync syncs a directory");
    assert!(!json_path.exists());
    assert!(secret.exists(), "the secret stays until the keystore unlink is durable");
    for sidecar in &sidecars {
        assert!(sidecar.exists(), "{} stays", sidecar.display());
    }
    assert!(reloaded_denylist(keystore_dir.path()).contains(&pk), "the key is denied on restart");
    assert!(adapter.has_key(&pk), "the key stays registered so DELETE can be retried");

    assert!(adapter.delete_keystore(&pk).expect("retry"));
    assert_eq!(dir_sync_calls(), 3, "the retry fsyncs the keystore and the secrets directory");
    assert!(!secret.exists(), "the retry removes the secret");
    for sidecar in &sidecars {
        assert!(!sidecar.exists(), "the retry removes {}", sidecar.display());
    }
    assert!(reloaded_denylist(keystore_dir.path()).contains(&pk));
    assert!(!adapter.has_key(&pk));
}

#[test]
fn delete_skips_the_keystore_dir_sync_when_the_directory_is_missing() {
    let root = TempDir::new().unwrap();
    let missing = root.path().join("missing");
    let (adapter, _composite, _validators) = validators_backed_adapter(&missing);
    let pk = test_pubkey(0x5A);
    reset_dir_sync_calls();
    let removed = adapter.delete_keystore(&pk).expect("a missing keystore directory is skipped");
    assert!(!removed);
    assert_eq!(dir_sync_calls(), 0);
    assert!(reloaded_denylist(&missing).contains(&pk));
}

/// With keystore locking off, boot continues when `keystore_path` is absent
/// and keys come from a secret provider. DELETE then creates `keystore_path`
/// through the denylist insert, and every directory that gains an entry is
/// fsynced before `deleted`.
#[test]
fn delete_with_an_absent_keystore_path_fsyncs_every_directory_the_denylist_creates() {
    use crate::deletion_denylist::{take_syncs, Synced};

    let root = rvc_test_support::real_tempdir().unwrap();
    let absent = root.path().join("absent");
    let keystore_path = absent.join("keystore");
    let slashing_db_path = root.path().join("slashing.db");
    SlashingDb::open(&slashing_db_path).unwrap();
    let config = crate::config::Config {
        keystore_path: keystore_path.clone(),
        slashing_db_path,
        disable_keystore_locking: true,
        ..Default::default()
    };
    let handles = crate::bootstrap::open_slashing_db(
        &config,
        &crate::metrics::ProcessMetrics::for_test(),
        false,
        false,
    )
    .expect("boot continues without a keystore directory");
    assert!(!absent.exists());

    let composite = create_empty_composite_signer();
    let (adapter, _, _) = test_keystore_adapter(keystore_path.clone(), Arc::clone(&composite));
    let adapter = adapter.with_denylist(Arc::clone(&handles.denylist));
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    composite.add_local_key(sk);

    reset_dir_sync_calls();
    take_syncs();
    assert!(adapter.delete_keystore(&pk).expect("deleted"));
    assert_eq!(dir_sync_calls(), 0, "no keystore directory existed to fsync");
    assert_eq!(
        take_syncs(),
        [
            Synced::File(keystore_path.join(".rvc.deleted_keys")),
            Synced::Dir(root.path().to_path_buf()),
            Synced::Dir(absent),
            Synced::Dir(keystore_path.clone()),
        ]
    );
    assert!(!adapter.has_key(&pk));
    assert!(reloaded_denylist(&keystore_path).contains(&pk));
}

#[test]
fn delete_with_an_unremovable_secret_still_denylists() {
    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    block_on(adapter.import_keystore(&encrypt_json(&sk, password), password)).expect("import");
    // `remove_file` on a non-empty directory fails in the kernel for every
    // euid (EISDIR on Linux, EPERM on macOS). No hook, no chmod.
    let secret = secret_file(keystore_dir.path(), &pk);
    std::fs::remove_file(&secret).unwrap();
    std::fs::create_dir(&secret).unwrap();
    std::fs::write(secret.join("pinned"), b"pinned").unwrap();
    let err = adapter.delete_keystore(&pk).expect_err("a real unlink failure is reported");
    let msg = err.to_string();
    assert!(msg.contains("remove import password secret"), "{msg}");
    assert!(!msg.contains(password), "{msg}");
    assert!(reloaded_denylist(keystore_dir.path()).contains(&pk));
    assert!(adapter.has_key(&pk), "the key stays registered so DELETE can be retried");
    assert!(secret.join("pinned").exists());
    assert!(!keystore_dir.path().join(format!("{}.json", pubkey_hex(pk))).exists());
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            std::fs::create_dir(&target).unwrap();
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
        std::fs::set_permissions(&target, entry.metadata().unwrap().permissions()).unwrap();
    }
}

#[test]
fn reimport_after_a_crash_between_secret_and_keystore_succeeds() {
    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let crash = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();
    let json = encrypt_json(&sk, password);
    let (source, image) = (keystore_dir.path().to_path_buf(), crash.path().to_path_buf());
    adapter.set_after_secret_before_keystore_hook(Arc::new(move || copy_dir(&source, &image)));
    block_on(adapter.import_keystore(&json, password)).expect("import");
    assert!(secret_file(crash.path(), &pk).is_file(), "the crash image has the secret");
    let canonical = crash.path().join(format!("{}.json", pubkey_hex(pk)));
    assert!(!canonical.exists(), "the crash image has no keystore");

    std::fs::write(crash.path().join("notes.json"), b"{}").unwrap();
    let boot = || {
        let config = crate::config::Config {
            keystore_path: crash.path().to_path_buf(),
            ..Default::default()
        };
        crate::config::ServiceBuilder::for_test(config).build_key_manager()
    };
    let booted = boot().expect("a secret with no keystore warns");
    assert!(!booted.contains(&pk));

    let (reimport, _composite, _validators) = validators_backed_adapter(crash.path());
    block_on(reimport.import_keystore(&json, password)).expect("re-import over the crash image");
    assert!(canonical.is_file());
    assert!(boot().expect("boot after the re-import").contains(&pk));
}

/// Regular files under `dir`, relative and sorted.
fn files_under(dir: &std::path::Path) -> Vec<String> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.push(path.strip_prefix(dir).unwrap().display().to_string());
            }
        }
    }
    files.sort();
    files
}

/// What a keystore import of a remote pubkey leaves behind.
#[derive(Debug, PartialEq)]
struct AfterLocalImport {
    is_duplicate: bool,
    local: bool,
    remote: bool,
    secret_written: bool,
    files: Vec<String>,
}

/// 749-1, reverse direction. With its own `PubkeyMap` the keystore adapter's
/// later map check cannot see K, so only the backend check refuses it. Wired
/// as `build_keymanager_api` does (one map, one `TrackedKeys`), the refusal
/// comes before the import secret is written.
#[test]
fn local_import_of_a_remote_pubkey_is_a_duplicate() {
    for shared in [false, true] {
        let composite = create_empty_composite_signer();
        let keystore_dir = TempDir::new().unwrap();
        let (adapter, pubkey_map, _rx) =
            test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));
        let (remote, _remote_rx) = if shared {
            shared_remote_adapter(
                Arc::clone(&composite),
                pubkey_map,
                Arc::clone(&adapter.tracked_keys),
            )
        } else {
            let (remote, _, rx) = test_remote_adapter(Arc::clone(&composite), None);
            (remote, rx)
        };
        let secret_written = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&secret_written);
        adapter.set_after_secret_before_keystore_hook(Arc::new(move || {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }));
        let sk = SecretKey::generate();
        let pk = sk.public_key().to_bytes();
        remote
            .import_remote_key(pk, "https://signer.example.com".to_string())
            .expect("remote import");

        let result = block_on(adapter.import_keystore(&encrypt_json(&sk, "testpass"), "testpass"));

        assert_eq!(
            AfterLocalImport {
                is_duplicate: matches!(result, Err(ImportKeystoreError::Duplicate)),
                local: composite.has_local_key(&pk),
                remote: composite.has_remote_key(&pk),
                secret_written: secret_written.load(std::sync::atomic::Ordering::SeqCst),
                files: files_under(keystore_dir.path()),
            },
            AfterLocalImport {
                is_duplicate: true,
                local: false,
                remote: true,
                secret_written: false,
                files: Vec::new(),
            },
            "shared map and lock: {shared}; import {result:?}"
        );
    }
}

/// What a keystore import of a gRPC remote pubkey leaves behind.
#[derive(Debug, PartialEq)]
struct AfterGrpcKeyImport {
    is_duplicate: bool,
    local: bool,
    remote: bool,
    grpc: bool,
    secret_written: bool,
    files: Vec<String>,
    pubkey_map: Vec<Pubkey>,
    key_gen: u64,
}

/// K is only in `grpc_remote`. The keystore import call site refuses K before
/// the import secret is written, both with K in the `PubkeyMap` as boot leaves
/// it and without, where the later map check cannot see K.
#[test]
fn local_import_of_a_grpc_pubkey_is_a_duplicate() {
    for in_pubkey_map in [false, true] {
        let composite = create_empty_composite_signer();
        let keystore_dir = TempDir::new().unwrap();
        let (adapter, pubkey_map, key_gen) =
            test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));
        let sk = add_grpc_remote_key(&composite);
        let public = sk.public_key();
        let pk = public.to_bytes();
        if in_pubkey_map {
            pubkey_map.write().insert(pk, public);
        }
        let map_before: Vec<Pubkey> = pubkey_map.read().keys().copied().collect();
        let secret_written = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&secret_written);
        adapter.set_after_secret_before_keystore_hook(Arc::new(move || {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }));

        let result = block_on(adapter.import_keystore(&encrypt_json(&sk, "testpass"), "testpass"));

        assert_eq!(
            AfterGrpcKeyImport {
                is_duplicate: matches!(result, Err(ImportKeystoreError::Duplicate)),
                local: composite.has_local_key(&pk),
                remote: composite.has_remote_key(&pk),
                grpc: composite.has_grpc_remote(&pk),
                secret_written: secret_written.load(std::sync::atomic::Ordering::SeqCst),
                files: files_under(keystore_dir.path()),
                pubkey_map: pubkey_map.read().keys().copied().collect(),
                key_gen: *key_gen.borrow(),
            },
            AfterGrpcKeyImport {
                is_duplicate: true,
                local: false,
                remote: false,
                grpc: true,
                secret_written: false,
                files: Vec::new(),
                pubkey_map: map_before,
                key_gen: 0,
            },
            "K in the PubkeyMap: {in_pubkey_map}; import {result:?}"
        );
    }
}

/// Spins until `done()`. The deadline is a hang guard only.
fn spin_until(what: &str, done: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "hang guard: {what}");
        std::thread::yield_now();
    }
}

/// The points inside a remote import or delete where its section hook runs.
const SECTION_POINTS: [&str; 2] = ["before_change", "after_change"];

/// A keystore import started from inside a remote adapter section.
struct ImportInSection {
    /// The import blocked on `TrackedKeys` before it could end.
    waited: bool,
    thread: std::thread::JoinHandle<Result<Pubkey, ImportKeystoreError>>,
}

type ImportInSectionSlot = Arc<parking_lot::Mutex<Option<ImportInSection>>>;

/// Arms `remote` so that its next import or delete, at `point` with both
/// locks held, starts a keystore import of `sk` on another thread. The section
/// goes on only once that import has either blocked on `TrackedKeys` or ended.
fn import_inside_the_next_remote_section(
    remote: &RemoteKeyManagerAdapter,
    point: &'static str,
    keystore: &Arc<KeystoreManagerAdapter>,
    sk: &SecretKey,
) -> ImportInSectionSlot {
    let slot = ImportInSectionSlot::default();
    let filled = Arc::clone(&slot);
    let pending =
        parking_lot::Mutex::new(Some((Arc::clone(keystore), encrypt_json(sk, "testpass"))));
    remote.set_section_hook(Arc::new(move |at| {
        if at != point {
            return;
        }
        let Some((keystore, json)) = pending.lock().take() else {
            return;
        };
        let tracked_keys = Arc::clone(&keystore.tracked_keys);
        let before = tracked_keys.contended();
        let thread =
            std::thread::spawn(move || block_on(keystore.import_keystore(&json, "testpass")));
        spin_until("the keystore import neither blocked nor ended", || {
            tracked_keys.contended() > before || thread.is_finished()
        });
        let waited = tracked_keys.contended() > before;
        *filled.lock() = Some(ImportInSection { waited, thread });
    }));
    slot
}

/// Joins the import once the remote section has returned.
fn finish_import_in_section(slot: &ImportInSectionSlot) -> (bool, String) {
    let ImportInSection { waited, thread } =
        slot.lock().take().expect("the remote section ran the hook");
    spin_until("the keystore import did not end after the section", || thread.is_finished());
    let result = thread.join().expect("keystore import thread");
    (waited, format!("{:?}", result.map(|_| ())))
}

/// What a keystore import of K, started inside a remote section on K, leaves.
#[derive(Debug, PartialEq)]
struct AfterImportInSection {
    remote_op: String,
    local_import_waited: bool,
    local_import: String,
    local: bool,
    remote: bool,
    in_pubkey_map: bool,
    keystore_dir_empty: bool,
}

/// A remote import holds `TrackedKeys` from its duplicate check to its end. A
/// keystore import of K started just before or just after the remote insert
/// waits for that section, then finds the remote K and returns `duplicate`.
#[test]
fn keystore_import_inside_a_remote_import_waits_then_is_a_duplicate() {
    for point in SECTION_POINTS {
        let composite = create_empty_composite_signer();
        let keystore_dir = TempDir::new().unwrap();
        let (keystore, pubkey_map, _rx) =
            test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));
        let keystore = Arc::new(keystore);
        let (remote, _remote_rx) = shared_remote_adapter(
            Arc::clone(&composite),
            pubkey_map.clone(),
            Arc::clone(&keystore.tracked_keys),
        );
        let sk = SecretKey::generate();
        let pk = sk.public_key().to_bytes();
        let local = import_inside_the_next_remote_section(&remote, point, &keystore, &sk);

        let imported = remote.import_remote_key(pk, "https://signer.example.com".to_string());
        let (local_import_waited, local_import) = finish_import_in_section(&local);

        assert_eq!(
            AfterImportInSection {
                remote_op: format!("{imported:?}"),
                local_import_waited,
                local_import,
                local: composite.has_local_key(&pk),
                remote: composite.has_remote_key(&pk),
                in_pubkey_map: pubkey_map.read().contains_key(&pk),
                keystore_dir_empty: files_under(keystore_dir.path()).is_empty(),
            },
            AfterImportInSection {
                remote_op: "Ok(())".to_string(),
                local_import_waited: true,
                local_import: "Err(Duplicate)".to_string(),
                local: false,
                remote: true,
                in_pubkey_map: true,
                keystore_dir_empty: true,
            },
            "keystore import started at {point}"
        );
    }
}

/// A remote DELETE holds `TrackedKeys` from its lookup to its end. A keystore
/// import of K started just before or just after the removal waits for that
/// section, then imports K.
#[test]
fn keystore_import_inside_a_remote_delete_waits_then_imports() {
    for point in SECTION_POINTS {
        let composite = create_empty_composite_signer();
        let keystore_dir = TempDir::new().unwrap();
        let (keystore, pubkey_map, _rx) =
            test_keystore_adapter(keystore_dir.path().to_path_buf(), Arc::clone(&composite));
        let keystore = Arc::new(keystore);
        let (remote, _remote_rx) = shared_remote_adapter(
            Arc::clone(&composite),
            pubkey_map.clone(),
            Arc::clone(&keystore.tracked_keys),
        );
        let sk = SecretKey::generate();
        let pk = sk.public_key().to_bytes();
        remote.import_remote_key(pk, "https://signer.example.com".to_string()).expect("remote");
        let local = import_inside_the_next_remote_section(&remote, point, &keystore, &sk);

        let deleted = remote.delete_remote_key(&pk);
        let (local_import_waited, local_import) = finish_import_in_section(&local);

        assert_eq!(
            AfterImportInSection {
                remote_op: format!("{deleted:?}"),
                local_import_waited,
                local_import,
                local: composite.has_local_key(&pk),
                remote: composite.has_remote_key(&pk),
                in_pubkey_map: pubkey_map.read().contains_key(&pk),
                keystore_dir_empty: files_under(keystore_dir.path()).is_empty(),
            },
            AfterImportInSection {
                remote_op: "Ok(true)".to_string(),
                local_import_waited: true,
                local_import: "Ok(())".to_string(),
                local: true,
                remote: false,
                in_pubkey_map: true,
                keystore_dir_empty: false,
            },
            "keystore import started at {point}"
        );
    }
}

fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Starts again from the files on disk, with a password that opens each keystore.
///
/// For each of `keys`: `Some(enabled)` when it loads, `None` when it does not.
async fn restart<const N: usize>(
    keystore_dir: &std::path::Path,
    validators: &std::path::Path,
    keys: [Pubkey; N],
) -> Result<[Option<bool>; N], crate::bootstrap::BootstrapError> {
    let passwords = validators.with_file_name("passwords.txt");
    std::fs::write(&passwords, "*=testpass\n").unwrap();
    let config = crate::config::Config {
        keystore_path: keystore_dir.to_path_buf(),
        validators_config: Some(validators.to_path_buf()),
        password_file: Some(passwords),
        ..Default::default()
    };
    let denylist = reloaded_denylist(keystore_dir);
    let loaded = crate::bootstrap::load_signing_keys(
        &config,
        &crate::metrics::ProcessMetrics::for_test(),
        &denylist,
    )
    .await?;
    let builder = crate::config::ServiceBuilder::for_test(config);
    let store = builder.build_validator_store(Some(validators)).expect("validators file");
    builder.register_loaded_validators(&store, &loaded.pubkey_map);
    let map = loaded.pubkey_map.read();
    Ok(keys.map(|pk| map.contains_key(&pk).then(|| store.is_signing_enabled(&pk))))
}

/// A failed import beside the keystore of another key, which must always start.
struct FailedImport {
    keystore_dir: TempDir,
    validators_dir: TempDir,
    adapter: KeystoreManagerAdapter,
    sk: SecretKey,
    healthy: Pubkey,
    _restore: Vec<RestoreDirPerms>,
}

impl FailedImport {
    fn new() -> Self {
        let keystore_dir = TempDir::new().unwrap();
        let (adapter, _composite, validators_dir) = validators_backed_adapter(keystore_dir.path());
        let healthy = SecretKey::generate();
        let pk = healthy.public_key().to_bytes();
        let json = keystore_dir.path().join(format!("{}.json", pubkey_hex(pk)));
        std::fs::write(json, encrypt_json(&healthy, "testpass")).unwrap();
        let secrets = keystore_dir.path().join(".rvc.keymanager-secrets");
        let dirs = [secrets.as_path(), keystore_dir.path(), validators_dir.path()];
        let restore = dirs.map(|dir| RestoreDirPerms(dir.to_path_buf())).into();
        let sk = SecretKey::generate();
        Self { keystore_dir, validators_dir, adapter, sk, healthy: pk, _restore: restore }
    }

    fn pk(&self) -> Pubkey {
        self.sk.public_key().to_bytes()
    }

    fn json(&self) -> std::path::PathBuf {
        self.keystore_dir.path().join(format!("{}.json", pubkey_hex(self.pk())))
    }

    fn secrets(&self) -> std::path::PathBuf {
        self.keystore_dir.path().join(".rvc.keymanager-secrets")
    }

    fn denylist(&self) -> std::path::PathBuf {
        self.keystore_dir.path().join(".rvc.deleted_keys")
    }

    /// The rollback of the import cannot change `locked`.
    async fn run(&self, locked: &[&std::path::Path]) {
        let dirs: Vec<_> = locked.iter().map(|dir| dir.to_path_buf()).collect();
        let hook = dirs.clone();
        self.adapter.set_before_discard_hook(Arc::new(move || {
            hook.iter().for_each(|dir| set_mode(dir, 0o555));
        }));
        let json = encrypt_json(&self.sk, "testpass");
        let result = self.adapter.import_keystore(&json, "testpass").await;
        dirs.iter().for_each(|dir| set_mode(dir, 0o700));
        assert!(result.is_err());
    }

    async fn restart(&self) -> Result<[Option<bool>; 2], crate::bootstrap::BootstrapError> {
        let toml = self.validators_dir.path().join("validators.toml");
        restart(self.keystore_dir.path(), &toml, [self.pk(), self.healthy]).await
    }
}

/// Boot loads both files, so DELETE must find them. The denylist stops a copy that comes back.
#[tokio::test]
async fn delete_removes_each_form_of_keystore_that_boot_loads() {
    for form in ["deep", "array"] {
        let import = FailedImport::new();
        let json = encrypt_json(&import.sk, "testpass");
        let document = if form == "deep" {
            let deep = "[".repeat(200) + &"]".repeat(200);
            json.replacen('{', &format!(r#"{{"extra":{deep},"#), 1)
        } else {
            let v: serde_json::Value = serde_json::from_str(&json).unwrap();
            let fields = ["crypto", "description", "pubkey", "path", "uuid", "version"];
            serde_json::Value::from(fields.map(|field| v[field].clone()).to_vec()).to_string()
        };
        std::fs::write(import.json(), &document).unwrap();
        assert_eq!(import.restart().await.expect("boot"), [Some(true), Some(true)], "{form}");

        assert!(import.adapter.delete_keystore(&import.pk()).expect("delete"), "{form}");
        assert!(!import.json().exists(), "{form}");

        std::fs::write(import.json(), &document).unwrap();
        assert_eq!(import.restart().await.expect("boot"), [None, Some(true)], "{form}");
    }
}

/// The file can be good again at the next start. The denylist then stops the key.
#[tokio::test]
#[tracing_test::traced_test]
async fn delete_logs_an_unreadable_keystore_and_the_key_stays_deleted() {
    let import = FailedImport::new();
    std::fs::write(import.json(), [0xff]).unwrap();
    let dangling = import.keystore_dir.path().join("dangling.json");
    std::os::unix::fs::symlink("no-such-file", &dangling).unwrap();

    assert!(!import.adapter.delete_keystore(&import.pk()).expect("delete"));
    assert!(import.json().exists());
    assert!(logs_contain("DELETE cannot read a keystore file and leaves it in place"));
    assert!(logs_contain(&format!("{}.json", pubkey_hex(import.pk()))));
    assert!(logs_contain("dangling.json"));

    std::fs::remove_file(&dangling).unwrap();
    std::fs::write(import.json(), encrypt_json(&import.sk, "testpass")).unwrap();
    assert_eq!(import.restart().await.expect("boot"), [None, Some(true)]);
}

#[tokio::test]
#[tracing_test::traced_test]
async fn delete_skips_a_directory_with_the_name_of_a_keystore() {
    let import = FailedImport::new();
    let directory = import.keystore_dir.path().join("x.json");
    std::fs::create_dir(&directory).unwrap();

    import.adapter.delete_keystore(&import.pk()).expect("delete");
    assert!(directory.is_dir());
    assert!(!logs_contain("DELETE cannot read a keystore file"));
}

/// The keystore file, the denylist entry and the disabled row all fail.
#[tokio::test]
async fn leftover_of_a_failed_import_does_not_load_when_no_exclusion_can_be_saved() {
    for after_rename in [false, true] {
        let import = FailedImport::new();
        if after_rename {
            import.adapter.fail_after_keystore_rename();
        } else {
            import.adapter.fail_after_admit();
        }
        let denylist = import.denylist();
        import.run(&[import.keystore_dir.path(), import.validators_dir.path(), &denylist]).await;
        assert!(import.json().exists(), "the fault must leave the keystore file");
        assert_eq!(
            import.restart().await.expect("boot"),
            [None, Some(true)],
            "after_rename={after_rename}"
        );
    }
}

/// The disabled row is enough, so the file stays and boot starts all the keys.
#[tokio::test]
async fn leftover_of_a_failed_import_with_a_saved_disabled_row_does_not_stop_the_boot() {
    for after_rename in [false, true] {
        let import = FailedImport::new();
        if after_rename {
            import.adapter.fail_after_keystore_rename();
        } else {
            import.adapter.fail_after_admit();
        }
        import.run(&[import.keystore_dir.path(), &import.secrets(), &import.denylist()]).await;
        assert_eq!(
            import.restart().await.expect("boot"),
            [Some(false), Some(true)],
            "after_rename={after_rename}"
        );
    }
}

/// All the directories are read-only, and the import password stays. The rollback
/// can still append to the denylist and write the validators file in place.
#[tokio::test]
async fn failed_import_in_read_only_directories_does_not_stop_the_boot() {
    for window in [0, 30] {
        let import = FailedImport::new();
        import.adapter.set_doppelganger_window(std::time::Duration::from_secs(window));
        import.adapter.fail_after_admit();
        let secrets = import.secrets();
        import.run(&[import.keystore_dir.path(), import.validators_dir.path(), &secrets]).await;
        assert!(secrets.join(pubkey_hex(import.pk())).exists(), "the password must stay");
        assert!(std::fs::metadata(import.json()).unwrap().len() > 0);
        assert_eq!(import.restart().await.expect("boot"), [None, Some(true)], "window={window}");
    }
}

/// Boot does not go on with a password whose keystore is empty.
#[tokio::test]
async fn leftover_of_a_failed_import_with_its_password_and_no_exclusion_stops_the_boot() {
    let import = FailedImport::new();
    import.adapter.fail_after_admit();
    let (secrets, denylist) = (import.secrets(), import.denylist());
    let dirs = [import.keystore_dir.path(), import.validators_dir.path()];
    import.run(&[dirs[0], dirs[1], &secrets, &denylist]).await;
    let error = import.restart().await.expect_err("the key must not load").to_string();
    assert!(error.contains("keystore is corrupt"), "{error}");
}

/// The partial name can be a link to a keystore that the import did not write.
#[tokio::test]
async fn failed_import_does_not_write_through_a_link_on_its_partial_name() {
    for symlink in [false, true] {
        let import = FailedImport::new();
        let other = import.validators_dir.path().join("other-keystore");
        std::fs::write(&other, "of the operator").unwrap();
        let partial = import.json().with_extension("json.partial");
        if symlink {
            std::os::unix::fs::symlink(&other, &partial).unwrap();
        } else {
            std::fs::hard_link(&other, &partial).unwrap();
        }
        import.adapter.fail_after_admit();
        import.run(&[import.keystore_dir.path(), import.validators_dir.path()]).await;
        let text = std::fs::read_to_string(&other).unwrap();
        assert_eq!(text, "of the operator", "symlink={symlink}");
    }
}

/// The import fails before it renames its file, so the file on that name is not its own.
#[tokio::test]
async fn failed_import_does_not_empty_a_keystore_that_it_did_not_write() {
    let import = FailedImport::new();
    import.adapter.set_doppelganger_window(std::time::Duration::from_secs(30));
    std::fs::write(import.json(), "of the operator").unwrap();
    set_mode(import.validators_dir.path(), 0o555);
    import.run(&[import.keystore_dir.path()]).await;
    assert_eq!(std::fs::read_to_string(import.json()).unwrap(), "of the operator");
}

/// Another admission of the key wins after the rename, and its row stays enabled.
#[tokio::test]
async fn failed_import_empties_its_keystore_after_a_late_duplicate() {
    let import = FailedImport::new();
    let admissions = Arc::clone(&import.adapter.admissions);
    #[allow(clippy::disallowed_methods)] // Test-only: never log these bytes.
    let secret = import.sk.to_bytes();
    let dir = import.keystore_dir.path().to_path_buf();
    import.adapter.set_before_admit_hook(Arc::new(move || {
        let key = SecretKey::from_bytes(&secret).expect("secret");
        admissions.admit(key, crate::key_admission::AdmissionSource::RawSecret).expect("admit");
        set_mode(&dir, 0o555);
    }));
    let json = encrypt_json(&import.sk, "testpass");
    let error = import.adapter.import_keystore(&json, "testpass").await.expect_err("duplicate");
    assert!(matches!(error, ImportKeystoreError::Duplicate), "{error:?}");
    assert_eq!(std::fs::metadata(import.json()).unwrap().len(), 0);
}

/// After a power loss, an unlink that is not synced can come back.
#[tokio::test]
async fn failed_import_empties_its_keystore_when_the_unlink_is_not_synced() {
    let import = FailedImport::new();
    let kept = import.validators_dir.path().join("after-power-loss");
    let (json, link, validators) =
        (import.json(), kept.clone(), import.validators_dir.path().to_path_buf());
    import.adapter.set_before_discard_hook(Arc::new(move || {
        std::fs::hard_link(&json, &link).unwrap();
        set_mode(&validators, 0o555);
        reset_dir_sync_calls();
        // The first call is for the secrets directory.
        super::super::keystore::IMPORT_SECRET_DIR_SYNC_FAIL_ON_CALL.with(|call| call.set(2));
    }));
    import.adapter.fail_after_admit();
    let json = encrypt_json(&import.sk, "testpass");
    assert!(import.adapter.import_keystore(&json, "testpass").await.is_err());
    assert!(!import.json().exists());
    assert_eq!(std::fs::metadata(&kept).unwrap().len(), 0);
}

/// #1168: a panic in the blocking import is an error with the kind and the
/// task id, and no part of the panic payload.
#[test]
fn a_panicked_import_task_returns_its_kind_and_no_payload() {
    let password = "import-only-testpass";
    let keystore_dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(keystore_dir.path());
    let sk = SecretKey::generate();
    adapter.set_during_blocking_hook(Arc::new(|| panic!("sentinel-1168-import")));

    let err = block_on(adapter.import_keystore(&encrypt_json(&sk, password), password))
        .expect_err("the import task panics");

    let msg = err.to_string();
    assert!(!msg.contains("sentinel") && !format!("{err:?}").contains("sentinel"), "{err:?}");
    assert!(msg.contains("keystore import task ") && msg.ends_with(" panicked"), "{msg}");
    assert!(!adapter.has_key(&sk.public_key().to_bytes()));
}

#[test]
fn test_parsed_keystore_pubkey_fallback_reads_only_the_pubkey_field() {
    use super::super::keystore::parsed_keystore_pubkey;

    let pubkey = [0xab; 48];
    let pubkey_hex = hex::encode(pubkey);
    // Version 3 fails `Keystore::from_json`, so the fallback reads the file.
    let refused = format!(
        r#"{{"crypto":{{"cipher":{{"message":"00"}}}},"pubkey":"0x{pubkey_hex}","version":3}}"#
    );
    assert_eq!(parsed_keystore_pubkey(&refused), Some(pubkey));
    let bare = format!(r#" {{"pubkey":"{pubkey_hex}","deep":[[[{{"a":1}}]]]}}"#);
    assert_eq!(parsed_keystore_pubkey(&bare), Some(pubkey));

    let list = format!(r#"["{pubkey_hex}"]"#);
    assert_eq!(parsed_keystore_pubkey(&list), None, "a list of pubkeys is not a keystore");
    for content in [
        r#"{"crypto":{},"version":3}"#,
        r#"{"pubkey":null}"#,
        r#"{"pubkey":7}"#,
        r#"{"pubkey":"0x00"}"#,
        r#"["pubkey"]"#,
        "not json",
    ] {
        assert_eq!(parsed_keystore_pubkey(content), None, "content {content}");
    }
}

/// The log of each span. The warning of a dropped request has no test span.
fn global_log() -> String {
    String::from_utf8_lossy(&tracing_test::internal::global_buf().lock().unwrap()).into_owned()
}

const DISCONNECTED: &str = "imported key is disabled: the client disconnected";

/// Fail unless `count` log lines name the key and say that it is disabled and
/// needs a restart.
fn check_disconnect_warnings(lines: &[&str], pk: &[u8; 48], count: usize) -> Result<(), String> {
    let key = observability::logging::TruncatedPubkey::new(&hex::encode(pk)).to_string();
    let found = lines
        .iter()
        .filter(|line| {
            line.contains(" WARN ")
                && line.contains(DISCONNECTED)
                && line.contains("restart rvc to enable the key")
                && line.contains(&key)
        })
        .count();
    if found == count {
        Ok(())
    } else {
        Err(format!("{found} warnings, not {count}: {lines:#?}"))
    }
}

/// Run an import to its end on the blocking pool, run `before_drop`, and drop
/// the future that holds the result. That is what a client disconnect does.
fn drop_a_finished_import(
    adapter: &KeystoreManagerAdapter,
    sk: &SecretKey,
    before_drop: impl FnOnce(),
) {
    use std::task::{Context, Poll, Wake, Waker};

    struct Finished(std::sync::mpsc::SyncSender<()>);
    impl Wake for Finished {
        fn wake(self: Arc<Self>) {
            let _ = self.0.try_send(());
        }
    }

    let json = encrypt_json(sk, "testpass");
    let (finished_tx, finished_rx) = std::sync::mpsc::sync_channel(1);
    let waker = Waker::from(Arc::new(Finished(finished_tx)));
    let mut import = adapter.import_keystore(&json, "testpass");
    let polled = import.as_mut().poll(&mut Context::from_waker(&waker));
    assert!(matches!(polled, Poll::Pending), "the import runs on the blocking pool");
    finished_rx.recv_timeout(std::time::Duration::from_secs(10)).expect("the import ends");
    assert!(adapter.has_key(&sk.public_key().to_bytes()), "the import loaded the key");
    before_drop();
    drop(import);
}

/// #628: nobody starts the enable task of this import, so the key stays
/// disabled, and one warning names it.
#[tokio::test]
#[tracing_test::traced_test]
async fn disconnected_import_warns_that_the_key_is_disabled_until_a_restart() {
    let dir = TempDir::new().unwrap();
    let (adapter, _composite, validators) = validators_backed_adapter(dir.path());
    adapter.set_doppelganger_window(std::time::Duration::from_secs(30));
    let sk = SecretKey::generate();
    let pk = sk.public_key().to_bytes();

    drop_a_finished_import(&adapter, &sk, || {});

    logs_assert(|lines| check_disconnect_warnings(lines, &pk, 1));
    let disk =
        ValidatorStore::load_from_config(&validators.path().join("validators.toml")).unwrap();
    assert!(!disk.is_signing_enabled(&pk), "the warning must not enable the key");
}

/// A received import, an import with no hold (detection off), and a key that a
/// DELETE removed before the drop need no restart.
#[tokio::test]
#[tracing_test::traced_test]
async fn an_import_that_needs_no_restart_does_not_warn() {
    let dir = TempDir::new().unwrap();
    let (adapter, _composite, _validators) = validators_backed_adapter(dir.path());
    let no_hold = SecretKey::generate();
    drop_a_finished_import(&adapter, &no_hold, || {});

    adapter.set_doppelganger_window(std::time::Duration::from_secs(30));
    let received = SecretKey::generate();
    let json = encrypt_json(&received, "testpass");
    adapter.import_keystore(&json, "testpass").await.expect("import");

    let deleted = SecretKey::generate();
    let deleted_pk = deleted.public_key().to_bytes();
    drop_a_finished_import(&adapter, &deleted, || {
        assert!(adapter.delete_keystore(&deleted_pk).expect("delete"));
        adapter.admissions().revoke_failed_import(&deleted_pk, true);
    });

    logs_assert(|lines| match lines.iter().find(|line| line.contains(DISCONNECTED)) {
        Some(line) => Err(format!("unexpected warning: {line}")),
        None => Ok(()),
    });
}
