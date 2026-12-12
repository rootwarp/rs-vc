use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use common_metrics::Registry;
use crypto::{CompositeSigner, KeyManager, LocalSigner, SecretKey, Signer as _};
use rvc_secret_provider::{
    KeyMaterial, KeySourceManager, MockSecretProvider, RefreshService, SecretKeyEntry,
    SecretProviderError, SecretProviderMetrics,
};
use tokio_util::sync::CancellationToken;

fn make_raw_key_entry(
    id: &str,
    sk: &SecretKey,
) -> (SecretKeyEntry, Result<KeyMaterial, SecretProviderError>) {
    #[allow(clippy::disallowed_methods)] // test-only comparison of key material already in scope
    let bytes: [u8; 32] = sk.to_bytes();
    (SecretKeyEntry { id: id.to_string(), pubkey_hex: None }, Ok(KeyMaterial::raw_key(&bytes)))
}

#[tokio::test]
async fn test_mock_provider_keys_visible_in_key_manager_and_signable() {
    let sk = SecretKey::generate();
    let pubkey_bytes = sk.public_key().to_bytes();

    let provider = MockSecretProvider {
        name: "mock-cloud".to_string(),
        keys: vec![make_raw_key_entry("cloud-key-1", &sk)],
        list_error: None,
    };

    let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
    let mut km = KeyManager::new();
    let summary = ksm.load_all(&mut km).await.expect("load_all should succeed");

    assert_eq!(summary.per_provider.len(), 1);
    assert_eq!(summary.per_provider[0].loaded, 1);
    assert_eq!(km.len(), 1);

    let signer = LocalSigner::new(km);
    let signing_root = [0xABu8; 32];
    let signature = signer.sign(&signing_root, &pubkey_bytes).await;
    assert!(signature.is_ok(), "should be able to sign with cloud-loaded key");
}

#[tokio::test]
async fn test_mixed_filesystem_and_cloud_keys_coexist() {
    let fs_sk = SecretKey::generate();
    let fs_pubkey_bytes = fs_sk.public_key().to_bytes();
    let mut km = KeyManager::new();
    km.insert(fs_sk);
    assert_eq!(km.len(), 1);

    let cloud_sk = SecretKey::generate();
    let cloud_pubkey_bytes = cloud_sk.public_key().to_bytes();

    let provider = MockSecretProvider {
        name: "mock-cloud".to_string(),
        keys: vec![make_raw_key_entry("cloud-key-1", &cloud_sk)],
        list_error: None,
    };

    let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
    let summary = ksm.load_all(&mut km).await.expect("load_all should succeed");

    assert_eq!(summary.per_provider[0].loaded, 1);
    assert_eq!(km.len(), 2);

    let signer = LocalSigner::new(km);
    let signing_root = [0xCDu8; 32];

    let fs_sig = signer.sign(&signing_root, &fs_pubkey_bytes).await;
    assert!(fs_sig.is_ok(), "filesystem key should be signable");

    let cloud_sig = signer.sign(&signing_root, &cloud_pubkey_bytes).await;
    assert!(cloud_sig.is_ok(), "cloud key should be signable");
}

#[tokio::test]
async fn test_partial_failures_load_successful_keys_skip_failed() {
    let good_sk = SecretKey::generate();
    let good_pubkey_bytes = good_sk.public_key().to_bytes();

    let provider = MockSecretProvider {
        name: "partial-fail".to_string(),
        keys: vec![
            make_raw_key_entry("good-key", &good_sk),
            (
                SecretKeyEntry { id: "bad-key".to_string(), pubkey_hex: None },
                Err(SecretProviderError::Provider("network timeout".into())),
            ),
        ],
        list_error: None,
    };

    let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
    let mut km = KeyManager::new();
    let summary =
        ksm.load_all(&mut km).await.expect("load_all should succeed despite partial failure");

    assert_eq!(summary.per_provider[0].loaded, 1);
    assert_eq!(summary.per_provider[0].skipped, 1);
    assert_eq!(summary.per_provider[0].errors.len(), 1);
    assert_eq!(km.len(), 1);

    let signer = LocalSigner::new(km);
    let signing_root = [0xEFu8; 32];
    let sig = signer.sign(&signing_root, &good_pubkey_bytes).await;
    assert!(sig.is_ok(), "good key should be signable after partial failure");
}

// --- Phase 2 integration tests (SM-13) ---

#[tokio::test]
async fn test_refresh_discovers_new_key_available_via_composite_signer() {
    let initial_sk = SecretKey::generate();
    let initial_pubkey = initial_sk.public_key().to_bytes();

    let new_sk = SecretKey::generate();
    let new_pubkey = new_sk.public_key().to_bytes();

    // Provider has both keys, but only initial_sk is "known"
    let provider = Arc::new(MockSecretProvider {
        name: "refresh-test".to_string(),
        keys: vec![
            make_raw_key_entry("initial-key", &initial_sk),
            make_raw_key_entry("new-key", &new_sk),
        ],
        list_error: None,
    });

    // Set up CompositeSigner with only the initial key
    let mut km = KeyManager::new();
    km.insert(initial_sk);
    let composite = Arc::new(CompositeSigner::new(LocalSigner::new(km)));

    // RefreshService knows about initial key only
    let mut known = HashSet::new();
    known.insert(initial_pubkey);

    let cancel = CancellationToken::new();
    let mut service =
        RefreshService::for_test(vec![provider], known, Duration::from_secs(60), cancel);

    // Run one refresh cycle
    let new_keys = service.refresh().await;
    assert_eq!(new_keys.len(), 1, "should discover exactly one new key");
    assert_eq!(new_keys[0].public_key().to_bytes(), new_pubkey);

    // Add discovered key to composite signer (mimics the on_new_key callback)
    for sk in new_keys {
        composite.add_local_key(sk);
    }

    // Verify both keys are now signable via CompositeSigner
    let signing_root = [0x42u8; 32];
    let sig1 = composite.sign(&signing_root, &initial_pubkey).await;
    assert!(sig1.is_ok(), "initial key should be signable");

    let sig2 = composite.sign(&signing_root, &new_pubkey).await;
    assert!(sig2.is_ok(), "newly discovered key should be signable via CompositeSigner");
}

/// Two processes in one test binary: each registry sees only the boot and the
/// refresh that got its handles, and the refresh adds to the total of its boot.
#[tokio::test]
async fn boot_and_refresh_report_only_on_the_registry_they_were_given() {
    let provider = || {
        Arc::new(MockSecretProvider {
            name: "shared-name".to_string(),
            keys: vec![
                make_raw_key_entry("k1", &SecretKey::generate()),
                make_raw_key_entry("k2", &SecretKey::generate()),
                (
                    SecretKeyEntry { id: "bad-key".to_string(), pubkey_hex: None },
                    Err(SecretProviderError::Provider("simulated failure".into())),
                ),
            ],
            list_error: None,
        })
    };
    let (registry, other) = (Registry::new(), Registry::new());
    let metrics = SecretProviderMetrics::register(&registry).expect("register");
    let other_metrics = SecretProviderMetrics::register(&other).expect("register on the other");

    let boot = KeySourceManager::from_arc(vec![provider()], metrics.clone());
    boot.load_all(&mut KeyManager::new()).await.expect("boot load");
    assert_samples(&registry, Some([2.0, 1.0, 1.0]));
    assert_samples(&other, None);

    let cancel = CancellationToken::new();
    let interval = Duration::from_secs(60);
    let mut refresh =
        RefreshService::new(vec![provider()], HashSet::new(), interval, cancel.clone(), metrics);
    assert_eq!(refresh.refresh().await.len(), 2);
    assert_samples(&registry, Some([4.0, 2.0, 2.0]));
    assert_samples(&other, None);

    let mut other_refresh =
        RefreshService::new(vec![provider()], HashSet::new(), interval, cancel, other_metrics);
    assert_eq!(other_refresh.refresh().await.len(), 2);
    assert_samples(&registry, Some([4.0, 2.0, 2.0]));
    assert_samples(&other, Some([2.0, 1.0, 1.0]));
}

/// Keys loaded, `provider` errors, and load-duration observations of the source
/// `shared-name`. `None` when the registry has no sample.
fn assert_samples(registry: &Registry, expected: Option<[f64; 3]>) {
    let text = registry.encode().expect("encode");
    let samples = [
        "rvc_secret_provider_keys_loaded{source=\"shared-name\"} ",
        "rvc_secret_provider_errors_total{source=\"shared-name\",error_type=\"provider\"} ",
        "rvc_secret_provider_load_duration_seconds_count{source=\"shared-name\"} ",
    ]
    .map(|series| {
        text.lines()
            .find_map(|line| line.strip_prefix(series))
            .map(|value| value.parse::<f64>().expect("sample value"))
    });
    assert_eq!(samples, expected.map_or([None; 3], |values| values.map(Some)), "{text}");
}
