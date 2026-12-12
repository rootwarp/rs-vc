use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use observability::logging::TruncatedPubkey;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::key_source_manager::{
    fetch_provider_keys, record_list_keys_failure, DecryptLimiter, KeysLoadedUpdate,
    DEFAULT_DECRYPT_CONCURRENCY, DEFAULT_FETCH_CONCURRENCY, DEFAULT_KEY_FETCH_TIMEOUT,
};
use crate::metrics::SecretProviderMetrics;
use crate::SecretKeyEntry;
use crate::SecretProvider;
use crypto::{Keypair, SecretKey};

/// Predicate: return `true` if a pubkey must not be loaded (Keymanager DELETE denylist).
pub type DenylistCheck = Arc<dyn Fn(&[u8; 48]) -> bool + Send + Sync>;

pub struct RefreshService {
    providers: Vec<Arc<dyn SecretProvider>>,
    known_pubkeys: HashSet<[u8; 48]>,
    /// `(provider slot, secret id) → pubkey` for ids this process has already resolved.
    /// Each entry also holds the last pubkey that a listing gave for the id.
    ///
    /// The slot is the provider's index in [`Self::providers`]. That vec is fixed by
    /// [`Self::new`] / [`Self::with_denylist`]; nothing adds, removes, or reorders it,
    /// so the slot stays stable for the life of the service. [`SecretProvider::name`]
    /// is a log label, not an identity: two providers may share a name, and the same
    /// opaque id under two slots is two keys.
    ///
    /// An entry is inserted only after a fetch returns that pubkey (admitted, already
    /// known, or skipped by the post-fetch denylist). A fetch error, timeout, or
    /// decrypt failure is not inserted. [`Self::run`] drops every entry whose pubkey
    /// `on_new_key` rejects. A successful listing drops the ids of its slot that it
    /// does not have, so the map has at most the listed ids. It also drops an id
    /// whose listed `pubkey_hex` is neither the cached pubkey nor the last listed
    /// pubkey (see [`CachedId::is_stale`]). The map holds pubkey bytes only: no
    /// [`SecretKey`], keystore JSON, or password.
    ///
    /// A new key under a cached id is not seen while the old pubkey is known or
    /// denylisted, if the listing gives no pubkey for the id or its listed pubkey
    /// does not change.
    known_ids: HashMap<(usize, String), CachedId>,
    /// Live denylist check (SEC-1b). Consulted every refresh so a key deleted
    /// mid-process is not re-added from the secret provider.
    is_denied: Option<DenylistCheck>,
    interval: Duration,
    fetch_timeout: Duration,
    fetch_concurrency: usize,
    /// Conversions for this service. Not shared with [`crate::KeySourceManager`].
    decrypt_limiter: DecryptLimiter,
    cancel_token: CancellationToken,
    metrics: SecretProviderMetrics,
}

impl RefreshService {
    /// Reports on the families of `metrics`. The [`crate::KeySourceManager`] of the
    /// boot gets a clone of the same handles, because a refresh adds to its total.
    pub fn new(
        providers: Vec<Arc<dyn SecretProvider>>,
        known_pubkeys: HashSet<[u8; 48]>,
        interval: Duration,
        cancel_token: CancellationToken,
        metrics: SecretProviderMetrics,
    ) -> Self {
        Self::with_denylist(providers, known_pubkeys, None, interval, cancel_token, metrics)
    }

    /// [`Self::new`] on a registry of its own, for a test that reads no served metric.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn for_test(
        providers: Vec<Arc<dyn SecretProvider>>,
        known_pubkeys: HashSet<[u8; 48]>,
        interval: Duration,
        cancel_token: CancellationToken,
    ) -> Self {
        let metrics = SecretProviderMetrics::for_test();
        Self::new(providers, known_pubkeys, interval, cancel_token, metrics)
    }

    /// Like `new`, but never re-discovers pubkeys for which `is_denied` returns true.
    pub fn with_denylist(
        providers: Vec<Arc<dyn SecretProvider>>,
        known_pubkeys: HashSet<[u8; 48]>,
        is_denied: Option<DenylistCheck>,
        interval: Duration,
        cancel_token: CancellationToken,
        metrics: SecretProviderMetrics,
    ) -> Self {
        Self {
            providers,
            known_pubkeys,
            known_ids: HashMap::new(),
            is_denied,
            interval,
            fetch_timeout: DEFAULT_KEY_FETCH_TIMEOUT,
            fetch_concurrency: DEFAULT_FETCH_CONCURRENCY,
            decrypt_limiter: DecryptLimiter::new(DEFAULT_DECRYPT_CONCURRENCY),
            cancel_token,
            metrics,
        }
    }

    /// Override the per-key fetch timeout (shared pipeline default is 30s).
    pub fn with_fetch_timeout(mut self, timeout: Duration) -> Self {
        self.fetch_timeout = timeout;
        self
    }

    /// Override max concurrent `fetch_key` calls per provider.
    pub fn with_fetch_concurrency(mut self, concurrency: usize) -> Self {
        self.fetch_concurrency = concurrency.max(1);
        self
    }

    /// Use `limiter` for this service's conversions.
    #[cfg(test)]
    pub(crate) fn with_decrypt_limiter(mut self, limiter: DecryptLimiter) -> Self {
        self.decrypt_limiter = limiter;
        self
    }

    /// Fetch the listed keys that are not known yet and return them.
    ///
    /// The ids, pubkeys and keys that each provider's fetch gives are staged.
    /// They are marked known and logged only when the last provider ends. Each
    /// returned key is then counted in `rvc_secret_provider_keys_loaded`: the
    /// caller holds it. A drop of this future drops the
    /// stage, and each staged key zeroizes, so the next call fetches those ids
    /// again and checks them against the denylist and the listing of that call.
    /// A drop also aborts each fetch, each wait for a decrypt permit, and each
    /// wait for a decrypt on the blocking pool. A decrypt that has started keeps
    /// its permit until it ends. [`Self::run`] drops a refresh when
    /// `cancel_token` fires.
    pub async fn refresh(&mut self) -> Vec<SecretKey> {
        self.refresh_keypairs()
            .await
            .into_iter()
            .map(|(source, keypair)| {
                count_loaded(&self.metrics, &source);
                keypair.into_secret_key()
            })
            .collect()
    }

    /// [`Self::refresh`] without the count, with the name of the provider and the
    /// pubkey that the blocking conversion derived.
    async fn refresh_keypairs(&mut self) -> Vec<(String, Keypair)> {
        let start = Instant::now();
        let mut staged = Staged::default();

        for (slot, provider) in self.providers.iter().enumerate() {
            info!(
                source = %provider.name(),
                interval_secs = self.interval.as_secs(),
                "Refresh cycle start"
            );
            let provider_name = provider.name().to_string();
            let timer = Instant::now();

            let entries = match provider.list_keys().await {
                Ok(entries) => entries,
                Err(e) => {
                    warn!(
                        provider = %provider_name,
                        error = %e,
                        "Failed to list keys during refresh"
                    );
                    record_list_keys_failure(&self.metrics, &provider_name, &e, timer);
                    continue;
                }
            };

            forget_stale_ids(&mut self.known_ids, slot, &entries);

            // known_pubkeys / known_ids bookkeeping stays outside the shared pipeline.
            // Skip a fetch when list metadata already names a known pubkey, or when this
            // slot has resolved the id to a pubkey that is known or denylisted *now*.
            // `is_denied` is read every cycle, so a pubkey that leaves the denylist is
            // fetched again. The denylist check itself stays inside fetch_provider_keys
            // (hex precheck + post-fetch public_key check) for anything we do fetch.
            let listed_count = entries.len();
            let to_fetch: Vec<_> = entries
                .into_iter()
                .filter(|entry| self.should_fetch(slot, entry, &staged.pubkeys))
                .collect();
            let skipped = listed_count - to_fetch.len();
            if skipped > 0 {
                debug!(
                    source = %provider_name,
                    skipped,
                    "Skipped listed ids with a known or denylisted key"
                );
            }

            // Idle cycle: nothing to fetch — do not wipe KEYS_LOADED or observe a
            // no-op load duration sample (RF4-14 Findings 1 + 3).
            if to_fetch.is_empty() {
                continue;
            }

            let fetch = fetch_provider_keys(
                Arc::clone(provider),
                &to_fetch,
                self.is_denied.clone(),
                self.fetch_timeout,
                self.fetch_concurrency,
                timer,
                // Never .set the source-level gauge from a refresh delta.
                KeysLoadedUpdate::LeaveUnchanged,
                &self.decrypt_limiter,
                &self.metrics,
            )
            .await;

            let listed_at_fetch: HashMap<&str, Option<[u8; 48]>> =
                to_fetch.iter().map(|entry| (entry.id.as_str(), listed_pubkey(entry))).collect();
            let cached_id = |id: &str, pubkey: [u8; 48]| CachedId {
                pubkey,
                listed: listed_at_fetch.get(id).copied().flatten(),
            };

            for (id, keypair) in fetch.keys {
                let pubkey = keypair.pubkey_bytes();
                // Stage the id before the known-pubkey drop so an opaque id whose key
                // is already loaded is not fetched again. `keypair` still drops (and
                // zeroizes) on the continue below. Denylist was applied inside
                // fetch_provider_keys.
                let entry = cached_id(&id, pubkey);
                staged.ids.push(((slot, id), entry));
                if self.known_pubkeys.contains(&pubkey) || !staged.pubkeys.insert(pubkey) {
                    continue;
                }
                staged.keys.push((provider_name.clone(), keypair));
            }
            for (id, pubkey) in fetch.denied {
                let entry = cached_id(&id, pubkey);
                staged.ids.push(((slot, id), entry));
            }
        }

        let new_keys = self.commit(staged);
        let total = self.known_pubkeys.len();
        let new_count = new_keys.len();
        let duration_ms = start.elapsed().as_millis();
        info!(
            keys_refreshed_count = new_count,
            total = total,
            duration_ms = duration_ms,
            "Refresh cycle completed"
        );

        new_keys
    }

    /// Skip this id without calling `fetch_key`.
    ///
    /// A cached id is skipped only when its pubkey is already loaded or is
    /// denylisted on this call. A cache hit whose pubkey is neither is fetched
    /// again, which is how a cleared denylist entry is loaded. A rejected key
    /// is removed from the map, so the next cycle is a cache miss.
    ///
    /// `staged` holds the pubkeys that this refresh has found so far. They
    /// count as loaded, so a later provider does not fetch the same key.
    fn should_fetch(
        &self,
        slot: usize,
        entry: &SecretKeyEntry,
        staged: &HashSet<[u8; 48]>,
    ) -> bool {
        let loaded =
            |pubkey: &[u8; 48]| self.known_pubkeys.contains(pubkey) || staged.contains(pubkey);
        if let Some(pubkey) = self.cached_pubkey(slot, &entry.id) {
            if loaded(&pubkey) || self.is_denied.as_ref().is_some_and(|deny| deny(&pubkey)) {
                return false;
            }
        }
        !listed_pubkey(entry).is_some_and(|pk| loaded(&pk))
    }

    /// Apply the stage of a refresh that has ended: cache its ids, mark its
    /// pubkeys known, log each key, and return the keys with their provider name.
    /// The caller counts a key in `rvc_secret_provider_keys_loaded`.
    fn commit(&mut self, staged: Staged) -> Vec<(String, Keypair)> {
        self.known_ids.extend(staged.ids);
        let mut keys = Vec::with_capacity(staged.keys.len());
        for (source, keypair) in staged.keys {
            let pubkey = keypair.pubkey_bytes();
            let pubkey_hex = format!("0x{}", hex::encode(pubkey));
            info!(
                pubkey = %TruncatedPubkey::new(&pubkey_hex),
                source = %source,
                "Discovered new key during refresh"
            );
            self.known_pubkeys.insert(pubkey);
            keys.push((source, keypair));
        }
        keys
    }

    fn cached_pubkey(&self, slot: usize, id: &str) -> Option<[u8; 48]> {
        self.known_ids.get(&(slot, id.to_owned())).map(|cached| cached.pubkey)
    }

    /// Drop a key that was rejected or not offered from both sets, so the next
    /// cycle offers it again.
    fn forget_rejected_pubkey(&mut self, pubkey: &[u8; 48]) {
        self.known_pubkeys.remove(pubkey);
        self.known_ids.retain(|_, cached| cached.pubkey != *pubkey);
    }

    /// `on_new_key` returns `true` when the key was kept. Only a kept key adds
    /// to `rvc_secret_provider_keys_loaded`. `false` drops it from
    /// `known_pubkeys` and from every `known_ids` entry that maps to it, so the
    /// next refresh offers it again.
    ///
    /// Each call runs on the blocking pool, so `on_new_key` can wait for a
    /// lock. An abort of this future does not wait for a call that has
    /// started: that call ends on its own thread. A panic in `on_new_key`
    /// panics this future.
    ///
    /// Returns the service after `cancel_token` fires. A cancel during a
    /// refresh drops that refresh (see [`Self::refresh`]), so the return does
    /// not wait for a provider or a decrypt. A cancel during the offers stops
    /// them after the current call. A key that is not offered is forgotten
    /// like a rejected key.
    pub async fn run<F>(mut self, on_new_key: F) -> Self
    where
        F: Fn(SecretKey) -> bool + Send + Sync + 'static,
    {
        let on_new_key = Arc::new(on_new_key);
        let cancel_token = self.cancel_token.clone();
        loop {
            tokio::select! {
                biased;
                _ = cancel_token.cancelled() => break,
                _ = tokio::time::sleep(self.interval) => {}
            }
            let new_keys = tokio::select! {
                biased;
                _ = cancel_token.cancelled() => break,
                new_keys = self.refresh_keypairs() => new_keys,
            };
            for (source, keypair) in new_keys {
                let pubkey = keypair.pubkey_bytes();
                // After a cancel, the rest of the keys are not offered. Each one
                // drops here and zeroizes.
                let kept = !cancel_token.is_cancelled()
                    && offer_key(&on_new_key, keypair.into_secret_key()).await;
                if kept {
                    count_loaded(&self.metrics, &source);
                } else {
                    self.forget_rejected_pubkey(&pubkey);
                }
            }
        }
        self
    }
}

/// What one refresh has found. [`RefreshService::commit`] applies it when the
/// refresh ends. A dropped refresh drops it, and each staged key zeroizes.
#[derive(Default)]
struct Staged {
    /// Each id that a fetch resolved, with its cache entry.
    ids: Vec<((usize, String), CachedId)>,
    /// The pubkeys of `keys`, so a second id or provider adds no key twice.
    pubkeys: HashSet<[u8; 48]>,
    /// The keys that are not known yet, with the name of their provider.
    keys: Vec<(String, Keypair)>,
}

/// A resolved id: the pubkey of the key that the fetch returned, and the last
/// pubkey that a listing gave for the id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CachedId {
    pubkey: [u8; 48],
    listed: Option<[u8; 48]>,
}

impl CachedId {
    /// A listed pubkey that is neither the fetched pubkey nor the last listed pubkey
    /// names a new key under the id. A listing that gives no pubkey, or
    /// that names another key without a change, keeps the entry.
    fn is_stale(&self, listed_now: Option<[u8; 48]>) -> bool {
        listed_now.is_some_and(|pk| pk != self.pubkey && Some(pk) != self.listed)
    }
}

/// Keep only the ids of `slot` that `entries` lists and that are not stale, so
/// [`RefreshService::should_fetch`] decides on the listed pubkey of a stale id.
/// An entry that stays remembers the pubkey of this listing, if it gives one.
fn forget_stale_ids(
    known_ids: &mut HashMap<(usize, String), CachedId>,
    slot: usize,
    entries: &[SecretKeyEntry],
) {
    let listed: HashMap<&str, Option<[u8; 48]>> =
        entries.iter().map(|entry| (entry.id.as_str(), listed_pubkey(entry))).collect();
    known_ids.retain(|(s, id), cached| {
        if *s != slot {
            return true;
        }
        let Some(&listed_now) = listed.get(id.as_str()) else {
            return false;
        };
        if cached.is_stale(listed_now) {
            return false;
        }
        cached.listed = listed_now.or(cached.listed);
        true
    });
}

/// The pubkey that the listing gives for `entry`, if it parses.
fn listed_pubkey(entry: &SecretKeyEntry) -> Option<[u8; 48]> {
    let hex_str = entry.pubkey_hex.as_deref()?;
    eth_types::canonical::pubkey_hex::parse_pubkey_hex(hex_str).ok().map(|pk| *pk.as_bytes())
}

/// Add one key of `source` to the source total that boot set. Never overwrite it.
fn count_loaded(metrics: &SecretProviderMetrics, source: &str) {
    metrics.keys_loaded.with_label_values(&[source]).inc();
}

/// Call `on_new_key` on the blocking pool and return its answer.
async fn offer_key<F>(on_new_key: &Arc<F>, sk: SecretKey) -> bool
where
    F: Fn(SecretKey) -> bool + Send + Sync + 'static,
{
    let on_new_key = Arc::clone(on_new_key);
    match tokio::task::spawn_blocking(move || on_new_key(sk)).await {
        Ok(kept) => kept,
        Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
        // The runtime stopped before the call started.
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)] // Gate 1: tests round-trip raw key bytes for assertions; not a logging surface
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use parking_lot::Mutex;

    use async_trait::async_trait;
    use tracing::field::Visit;
    use tracing_subscriber::layer::SubscriberExt;
    use zeroize::Zeroizing;

    use super::*;
    use crate::key_source_manager::mock::{cheap_scrypt_keystore, MockSecretProvider};
    use crate::key_source_manager::{DecryptLimiter, DecryptProbe, DEFAULT_DECRYPT_CONCURRENCY};
    use crate::{KeyMaterial, SecretKeyEntry, SecretProvider, SecretProviderError};

    fn make_raw_key_entry(
        id: &str,
        sk: &SecretKey,
    ) -> (SecretKeyEntry, Result<KeyMaterial, SecretProviderError>) {
        let bytes: [u8; 32] = sk.to_bytes();
        (SecretKeyEntry { id: id.to_string(), pubkey_hex: None }, Ok(KeyMaterial::raw_key(&bytes)))
    }

    fn make_raw_key_entry_with_pubkey(
        id: &str,
        sk: &SecretKey,
    ) -> (SecretKeyEntry, Result<KeyMaterial, SecretProviderError>) {
        let bytes: [u8; 32] = sk.to_bytes();
        let pubkey_hex = format!("0x{}", hex::encode(sk.public_key().to_bytes()));
        (
            SecretKeyEntry { id: id.to_string(), pubkey_hex: Some(pubkey_hex) },
            Ok(KeyMaterial::raw_key(&bytes)),
        )
    }

    #[tokio::test]
    async fn test_refresh_detects_new_key() {
        let sk1 = SecretKey::generate();
        let sk2 = SecretKey::generate();

        let provider = MockSecretProvider {
            name: "test-provider".to_string(),
            keys: vec![make_raw_key_entry("key-1", &sk1), make_raw_key_entry("key-2", &sk2)],
            list_error: None,
        };

        // Only key-1 is known; key-2 should be detected as new
        let mut known = HashSet::new();
        known.insert(sk1.public_key().to_bytes());

        let cancel = CancellationToken::new();
        let mut service = RefreshService::for_test(
            vec![Arc::new(provider)],
            known,
            Duration::from_secs(60),
            cancel,
        );

        let new_keys = service.refresh().await;
        assert_eq!(new_keys.len(), 1);
        assert_eq!(new_keys[0].public_key().to_bytes(), sk2.public_key().to_bytes());
    }

    #[tokio::test]
    async fn test_refresh_same_keys_returns_empty() {
        let sk1 = SecretKey::generate();

        let provider = MockSecretProvider {
            name: "test-provider".to_string(),
            keys: vec![make_raw_key_entry("key-1", &sk1)],
            list_error: None,
        };

        let mut known = HashSet::new();
        known.insert(sk1.public_key().to_bytes());

        let cancel = CancellationToken::new();
        let mut service = RefreshService::for_test(
            vec![Arc::new(provider)],
            known,
            Duration::from_secs(60),
            cancel,
        );

        let new_keys = service.refresh().await;
        assert_eq!(new_keys.len(), 0);
    }

    /// RF3-15: early-skip path accepts uppercase `0X` pubkey_hex via canonical.
    #[tokio::test]
    async fn test_refresh_skips_known_key_with_uppercase_0x_pubkey_hex() {
        let sk = SecretKey::generate();
        let pk = sk.public_key().to_bytes();
        let bytes: [u8; 32] = sk.to_bytes();
        let pubkey_hex = format!("0X{}", hex::encode(pk).to_uppercase());
        let provider = MockSecretProvider {
            name: "test-provider".to_string(),
            keys: vec![(
                SecretKeyEntry { id: "key-1".to_string(), pubkey_hex: Some(pubkey_hex) },
                Ok(KeyMaterial::raw_key(&bytes)),
            )],
            list_error: None,
        };

        let mut known = HashSet::new();
        known.insert(pk);

        let cancel = CancellationToken::new();
        let mut service = RefreshService::for_test(
            vec![Arc::new(provider)],
            known,
            Duration::from_secs(60),
            cancel,
        );

        let new_keys = service.refresh().await;
        assert!(
            new_keys.is_empty(),
            "0X-prefixed known pubkey_hex must early-skip without re-fetch"
        );
    }

    #[tokio::test]
    async fn test_refresh_updates_known_set() {
        let sk1 = SecretKey::generate();
        let sk2 = SecretKey::generate();

        let provider = MockSecretProvider {
            name: "test-provider".to_string(),
            keys: vec![make_raw_key_entry("key-1", &sk1), make_raw_key_entry("key-2", &sk2)],
            list_error: None,
        };

        let cancel = CancellationToken::new();
        let mut service = RefreshService::for_test(
            vec![Arc::new(provider)],
            HashSet::new(),
            Duration::from_secs(60),
            cancel,
        );

        // First refresh: both keys are new
        let new_keys = service.refresh().await;
        assert_eq!(new_keys.len(), 2);

        // Second refresh: no new keys
        let new_keys = service.refresh().await;
        assert_eq!(new_keys.len(), 0);
    }

    #[tokio::test]
    async fn test_cancellation_stops_refresh_loop() {
        let provider = MockSecretProvider {
            name: "test-provider".to_string(),
            keys: vec![],
            list_error: None,
        };

        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();

        let service = RefreshService::for_test(
            vec![Arc::new(provider)],
            HashSet::new(),
            Duration::from_secs(3600), // very long interval
            cancel,
        );

        let call_count = Arc::new(Mutex::new(0u32));
        let call_count_clone = call_count.clone();

        let handle = tokio::spawn(async move {
            service
                .run(move |_| {
                    *call_count_clone.lock() += 1;
                    true
                })
                .await;
        });

        // Cancel immediately
        cancel_clone.cancel();

        // The task should complete quickly
        let result = tokio::time::timeout(Duration::from_secs(2), handle).await;
        assert!(result.is_ok(), "refresh loop should have stopped on cancellation");

        assert_eq!(*call_count.lock(), 0);
    }

    #[tokio::test]
    async fn test_refresh_with_no_providers() {
        let cancel = CancellationToken::new();
        let mut service =
            RefreshService::for_test(vec![], HashSet::new(), Duration::from_secs(60), cancel);

        let new_keys = service.refresh().await;
        assert!(new_keys.is_empty());
    }

    #[tokio::test]
    async fn test_refresh_provider_list_error_continues() {
        let sk = SecretKey::generate();

        let failing_provider = MockSecretProvider {
            name: "failing".to_string(),
            keys: vec![],
            list_error: Some(SecretProviderError::Auth("forbidden".into())),
        };

        let good_provider = MockSecretProvider {
            name: "good".to_string(),
            keys: vec![make_raw_key_entry("key-1", &sk)],
            list_error: None,
        };

        let cancel = CancellationToken::new();
        let mut service = RefreshService::for_test(
            vec![Arc::new(failing_provider), Arc::new(good_provider)],
            HashSet::new(),
            Duration::from_secs(60),
            cancel,
        );

        let new_keys = service.refresh().await;
        assert_eq!(new_keys.len(), 1);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_run_calls_callback_for_new_keys() {
        let sk = SecretKey::generate();
        let expected_pubkey = sk.public_key().to_bytes();

        let provider = MockSecretProvider {
            name: "test-provider".to_string(),
            keys: vec![make_raw_key_entry("key-1", &sk)],
            list_error: None,
        };

        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();

        let service = RefreshService::for_test(
            vec![Arc::new(provider)],
            HashSet::new(),
            Duration::from_millis(10), // very short interval for test
            cancel,
        );

        let captured_keys = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = captured_keys.clone();

        let handle = tokio::spawn(async move {
            service
                .run(move |sk| {
                    captured_clone.lock().push(sk.public_key().to_bytes());
                    true
                })
                .await;
        });

        // Wait for at least one refresh cycle
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel_clone.cancel();

        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;

        let keys = captured_keys.lock();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0], expected_pubkey);
    }

    /// A callback that rejects the key must not keep it in `known_pubkeys`.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_rejected_callback_is_offered_again() {
        let sk = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "test-provider".to_string(),
            keys: vec![make_raw_key_entry_with_pubkey("key-1", &sk)],
            list_error: None,
        };
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        let service = RefreshService::for_test(
            vec![Arc::new(provider)],
            HashSet::new(),
            Duration::from_millis(20),
            cancel,
        );
        let seen = Arc::new(Mutex::new(0u32));
        let seen_clone = Arc::clone(&seen);
        let handle = tokio::spawn(async move {
            service
                .run(move |_sk| -> bool {
                    let mut n = seen_clone.lock();
                    *n += 1;
                    false
                })
                .await;
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        cancel_clone.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        assert!(
            *seen.lock() >= 2,
            "a callback that returns false must see the key on a later refresh, saw {}",
            *seen.lock()
        );
    }

    /// A panic in `on_new_key` must panic `run`, so the caller sees a failed
    /// task.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_panic_in_on_new_key_panics_run() {
        let provider = MockSecretProvider {
            name: "test-provider".to_string(),
            keys: vec![make_raw_key_entry("key-1", &SecretKey::generate())],
            list_error: None,
        };
        let service = RefreshService::for_test(
            vec![Arc::new(provider)],
            HashSet::new(),
            Duration::from_secs(30),
            CancellationToken::new(),
        );
        let task = tokio::spawn(service.run(|_| panic!("injected on_new_key panic")));
        let joined = tokio::time::timeout(Duration::from_secs(300), task).await;
        assert!(
            joined.is_ok_and(|joined| joined.is_err_and(|err| err.is_panic())),
            "A panic in on_new_key must panic the task of run."
        );
    }

    #[tokio::test]
    async fn test_refresh_skips_known_pubkey_hex_early() {
        let sk1 = SecretKey::generate();
        let sk2 = SecretKey::generate();

        // sk1 has pubkey_hex set and is already known — should be skipped without fetch
        // sk2 has no pubkey_hex — will be fetched but is also known, skipped after fetch
        let provider = MockSecretProvider {
            name: "test-provider".to_string(),
            keys: vec![
                make_raw_key_entry_with_pubkey("key-1", &sk1),
                make_raw_key_entry("key-2", &sk2),
            ],
            list_error: None,
        };

        let mut known = HashSet::new();
        known.insert(sk1.public_key().to_bytes());
        known.insert(sk2.public_key().to_bytes());

        let cancel = CancellationToken::new();
        let mut service = RefreshService::for_test(
            vec![Arc::new(provider)],
            known,
            Duration::from_secs(60),
            cancel,
        );

        let new_keys = service.refresh().await;
        assert_eq!(new_keys.len(), 0);
    }

    /// A mock provider whose `fetch_key` sleeps for a configurable duration,
    /// used to test timeout behavior.
    struct SlowSecretProvider {
        name: String,
        entry_ids: Vec<String>,
        fetch_delay: Duration,
    }

    #[async_trait]
    impl SecretProvider for SlowSecretProvider {
        fn name(&self) -> &str {
            &self.name
        }

        async fn list_keys(&self) -> Result<Vec<SecretKeyEntry>, SecretProviderError> {
            Ok(self
                .entry_ids
                .iter()
                .map(|id| SecretKeyEntry { id: id.clone(), pubkey_hex: None })
                .collect())
        }

        async fn fetch_key(&self, _id: &str) -> Result<KeyMaterial, SecretProviderError> {
            tokio::time::sleep(self.fetch_delay).await;
            // Return a dummy key (won't be reached if timeout fires)
            let sk = crypto::SecretKey::generate();
            let bytes: [u8; 32] = sk.to_bytes();
            Ok(KeyMaterial::raw_key(&bytes))
        }
    }

    #[tokio::test]
    async fn test_refresh_fetch_timeout() {
        tokio::time::pause();

        let slow_provider = SlowSecretProvider {
            name: "slow".to_string(),
            entry_ids: vec!["slow-key-1".to_string()],
            fetch_delay: Duration::from_secs(60), // well over 30s timeout
        };

        let cancel = CancellationToken::new();
        let mut service = RefreshService::for_test(
            vec![Arc::new(slow_provider)],
            HashSet::new(),
            Duration::from_secs(300),
            cancel,
        );

        let new_keys = service.refresh().await;
        // The fetch should have timed out, so no keys are returned
        assert_eq!(new_keys.len(), 0);
    }

    // ── RF4-14: refresh metrics + post-fetch denylist ─────────────────────

    /// Refresh must emit the three `rvc_secret_provider_*` metric families.
    /// KEYS_LOADED is incremented by newly admitted keys (never overwritten with a cycle delta).
    #[tokio::test]
    async fn test_refresh_emits_secret_provider_metrics() {
        let sk_ok = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "refresh-metrics".to_string(),
            keys: vec![
                make_raw_key_entry("ok", &sk_ok),
                (
                    SecretKeyEntry { id: "bad".to_string(), pubkey_hex: None },
                    Err(SecretProviderError::Provider("fail".into())),
                ),
            ],
            list_error: None,
        };

        let cancel = CancellationToken::new();
        let mut service = RefreshService::for_test(
            vec![Arc::new(provider)],
            HashSet::new(),
            Duration::from_secs(60),
            cancel,
        );
        let metrics = service.metrics.clone();
        // Simulate boot having already set the source total.
        metrics.keys_loaded.with_label_values(&["refresh-metrics"]).set(5.0);
        let new_keys = service.refresh().await;
        assert_eq!(new_keys.len(), 1);

        let loaded = metrics.keys_loaded.with_label_values(&["refresh-metrics"]).get();
        assert_eq!(
            loaded, 6.0,
            "KEYS_LOADED must add newly admitted keys onto the boot total, not replace it"
        );
        let errors = metrics.errors.with_label_values(&["refresh-metrics", "provider"]).get();
        assert_eq!(errors, 1, "ERRORS_TOTAL must move on fetch failure");
        let observed =
            metrics.load_duration.with_label_values(&["refresh-metrics"]).get_sample_count();
        assert_eq!(observed, 1, "LOAD_DURATION_SECONDS must observe once per provider with work");
    }

    /// Idle refresh (all keys known via pubkey_hex) must not wipe boot KEYS_LOADED.
    #[tokio::test]
    async fn test_refresh_idle_does_not_wipe_keys_loaded_gauge() {
        let sk = SecretKey::generate();
        let pk = sk.public_key().to_bytes();
        let provider = MockSecretProvider {
            name: "refresh-gauge-preserve".to_string(),
            keys: vec![make_raw_key_entry_with_pubkey("known", &sk)],
            list_error: None,
        };

        let mut known = HashSet::new();
        known.insert(pk);
        let cancel = CancellationToken::new();
        let mut service = RefreshService::for_test(
            vec![Arc::new(provider)],
            known,
            Duration::from_secs(60),
            cancel,
        );
        let metrics = service.metrics.clone();
        metrics.keys_loaded.with_label_values(&["refresh-gauge-preserve"]).set(3.0);
        let new_keys = service.refresh().await;
        assert!(new_keys.is_empty());

        let loaded = metrics.keys_loaded.with_label_values(&["refresh-gauge-preserve"]).get();
        assert_eq!(loaded, 3.0, "idle refresh must leave boot KEYS_LOADED untouched");
        let observed =
            metrics.load_duration.with_label_values(&["refresh-gauge-preserve"]).get_sample_count();
        assert_eq!(observed, 0, "idle refresh with empty to_fetch must not observe load duration");
    }

    /// Post-fetch denylist: listed pubkey_hex absent, but fetched material is denylisted.
    #[tokio::test]
    async fn test_refresh_applies_post_fetch_denylist_check() {
        let sk_denied = SecretKey::generate();
        let sk_ok = SecretKey::generate();
        let pk_denied = sk_denied.public_key().to_bytes();

        // No pubkey_hex → early skip cannot see the denylist; post-fetch must catch it.
        let provider = MockSecretProvider {
            name: "refresh-post-deny".to_string(),
            keys: vec![make_raw_key_entry("denied", &sk_denied), make_raw_key_entry("ok", &sk_ok)],
            list_error: None,
        };

        let deny: DenylistCheck = Arc::new(move |pk: &[u8; 48]| *pk == pk_denied);
        let cancel = CancellationToken::new();
        let mut service = RefreshService::with_denylist(
            vec![Arc::new(provider)],
            HashSet::new(),
            Some(deny),
            Duration::from_secs(60),
            cancel,
            SecretProviderMetrics::for_test(),
        );

        let new_keys = service.refresh().await;
        assert_eq!(new_keys.len(), 1, "only non-denylisted key returned");
        assert_eq!(new_keys[0].public_key().to_bytes(), sk_ok.public_key().to_bytes());
        assert_ne!(new_keys[0].public_key().to_bytes(), pk_denied);
    }

    /// Concurrency cap: with limit 1, peak in-flight fetches never exceeds 1.
    #[tokio::test]
    async fn test_refresh_fetch_concurrency_is_bounded() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct PeakTrackingProvider {
            name: String,
            entry_ids: Vec<String>,
            in_flight: Arc<AtomicUsize>,
            peak: Arc<AtomicUsize>,
        }

        #[async_trait]
        impl SecretProvider for PeakTrackingProvider {
            fn name(&self) -> &str {
                &self.name
            }

            async fn list_keys(&self) -> Result<Vec<SecretKeyEntry>, SecretProviderError> {
                Ok(self
                    .entry_ids
                    .iter()
                    .map(|id| SecretKeyEntry { id: id.clone(), pubkey_hex: None })
                    .collect())
            }

            async fn fetch_key(&self, _id: &str) -> Result<KeyMaterial, SecretProviderError> {
                let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.peak.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(20)).await;
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                let sk = SecretKey::generate();
                let bytes: [u8; 32] = sk.to_bytes();
                Ok(KeyMaterial::raw_key(&bytes))
            }
        }

        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let provider = PeakTrackingProvider {
            name: "peak-track".to_string(),
            entry_ids: (0..6).map(|i| format!("k{i}")).collect(),
            in_flight: in_flight.clone(),
            peak: peak.clone(),
        };

        let cancel = CancellationToken::new();
        let mut service = RefreshService::for_test(
            vec![Arc::new(provider)],
            HashSet::new(),
            Duration::from_secs(60),
            cancel,
        )
        .with_fetch_concurrency(2);

        let new_keys = service.refresh().await;
        assert_eq!(new_keys.len(), 6);
        let observed_peak = peak.load(Ordering::SeqCst);
        assert!(
            observed_peak <= 2,
            "in-flight fetches must respect concurrency cap, peak={observed_peak}"
        );
        assert!(observed_peak >= 1, "at least one fetch must have run");
    }

    // ── W4-K3b: (provider slot, id) → pubkey cache ────────────────────────

    struct CountingProvider<P> {
        inner: P,
        fetches: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl<P: SecretProvider> SecretProvider for CountingProvider<P> {
        fn name(&self) -> &str {
            self.inner.name()
        }

        async fn list_keys(&self) -> Result<Vec<SecretKeyEntry>, SecretProviderError> {
            self.inner.list_keys().await
        }

        async fn fetch_key(&self, id: &str) -> Result<KeyMaterial, SecretProviderError> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            self.inner.fetch_key(id).await
        }
    }

    fn counting_raw(
        name: &str,
        id: &str,
        sk: &SecretKey,
        fetches: Arc<AtomicUsize>,
    ) -> CountingProvider<MockSecretProvider> {
        let (entry, material) = make_raw_key_entry(id, sk);
        assert!(entry.pubkey_hex.is_none(), "{id} must be an opaque id");
        CountingProvider {
            inner: MockSecretProvider {
                name: name.to_string(),
                keys: vec![(entry, material)],
                list_error: None,
            },
            fetches,
        }
    }

    fn pubkey_of(sk: &SecretKey) -> [u8; 48] {
        sk.public_key().to_bytes()
    }

    fn fresh_service(
        providers: Vec<Arc<dyn SecretProvider>>,
        known: HashSet<[u8; 48]>,
        deny: Option<DenylistCheck>,
    ) -> RefreshService {
        RefreshService::with_denylist(
            providers,
            known,
            deny,
            Duration::from_secs(60),
            CancellationToken::new(),
            SecretProviderMetrics::for_test(),
        )
    }

    /// One paused-time step of `RefreshService::run`. Returns the offered pubkey.
    async fn offered_pubkey(
        rx: &mut tokio::sync::mpsc::Receiver<[u8; 48]>,
        interval: Duration,
    ) -> [u8; 48] {
        if let Ok(pk) = rx.try_recv() {
            return pk;
        }
        tokio::time::timeout(interval.saturating_mul(3), rx.recv())
            .await
            .expect("paused clock reached an offer")
            .expect("offer channel stays open")
    }

    /// AC: a known opaque id is fetched once across two cycles and never returned.
    #[tokio::test]
    async fn an_opaque_known_id_is_fetched_once_across_two_cycles() {
        let sk = SecretKey::generate();
        let pk = pubkey_of(&sk);
        let fetches = Arc::new(AtomicUsize::new(0));
        let provider = counting_raw("opaque-known", "validator-7", &sk, Arc::clone(&fetches));
        let mut known = HashSet::new();
        known.insert(pk);
        let mut service = fresh_service(vec![Arc::new(provider)], known, None);

        let first = service.refresh().await;
        let second = service.refresh().await;

        assert!(first.is_empty(), "a known pubkey is not returned as new");
        assert!(second.is_empty(), "the second cycle still returns nothing");
        assert_eq!(fetches.load(Ordering::SeqCst), 1, "cache hit must not fetch or decrypt");
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk));
    }

    /// A new opaque id is fetched and returned once, then served from the cache.
    #[tokio::test]
    async fn a_new_opaque_id_is_fetched_once_then_cached() {
        let sk = SecretKey::generate();
        let pk = pubkey_of(&sk);
        let fetches = Arc::new(AtomicUsize::new(0));
        let provider = counting_raw("opaque-new", "validator-7", &sk, Arc::clone(&fetches));
        let mut service = fresh_service(vec![Arc::new(provider)], HashSet::new(), None);

        let first = service.refresh().await;
        assert_eq!(first.len(), 1);
        assert_eq!(pubkey_of(&first[0]), pk);
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        let second = service.refresh().await;
        assert!(second.is_empty());
        assert_eq!(fetches.load(Ordering::SeqCst), 1, "the second cycle is a cache hit");
        assert!(service.known_pubkeys.contains(&pk));
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk));
    }

    /// AC / NM-6: the same opaque id under two providers is cached per slot, not by name.
    #[tokio::test]
    async fn the_same_opaque_id_in_two_providers_is_cached_per_provider() {
        let sk_a = SecretKey::generate();
        let sk_b = SecretKey::generate();
        let pk_a = pubkey_of(&sk_a);
        let pk_b = pubkey_of(&sk_b);
        let fetches_a = Arc::new(AtomicUsize::new(0));
        let fetches_b = Arc::new(AtomicUsize::new(0));
        // Same log name on purpose: `name()` must not be the cache key.
        let provider_a = counting_raw("mock", "validator-7", &sk_a, Arc::clone(&fetches_a));
        let provider_b = counting_raw("mock", "validator-7", &sk_b, Arc::clone(&fetches_b));
        let mut known = HashSet::new();
        known.insert(pk_a);
        let mut service =
            fresh_service(vec![Arc::new(provider_a), Arc::new(provider_b)], known, None);

        let first = service.refresh().await;
        assert_eq!(first.len(), 1, "only provider B's key is new");
        assert_eq!(pubkey_of(&first[0]), pk_b);
        assert_eq!(fetches_a.load(Ordering::SeqCst), 1);
        assert_eq!(fetches_b.load(Ordering::SeqCst), 1);
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk_a));
        assert_eq!(service.cached_pubkey(1, "validator-7"), Some(pk_b));

        let second = service.refresh().await;
        assert!(second.is_empty());
        assert_eq!(fetches_a.load(Ordering::SeqCst), 1, "slot 0 cache hit");
        assert_eq!(fetches_b.load(Ordering::SeqCst), 1, "slot 1 cache hit");
    }

    /// AC: a denylisted opaque id is fetched once, hidden, and fetched again after the denylist clears.
    #[tokio::test]
    async fn a_denylisted_opaque_id_is_not_fetched_again() {
        let sk = SecretKey::generate();
        let pk = pubkey_of(&sk);
        let fetches = Arc::new(AtomicUsize::new(0));
        let provider = counting_raw("opaque-deny", "validator-9", &sk, Arc::clone(&fetches));
        let denied_now = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&denied_now);
        let is_denied: DenylistCheck =
            Arc::new(move |got| flag.load(Ordering::SeqCst) && *got == pk);
        let mut service = fresh_service(vec![Arc::new(provider)], HashSet::new(), Some(is_denied));

        let first = service.refresh().await;
        assert!(first.is_empty(), "a denylisted key is not returned");
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        assert_eq!(service.cached_pubkey(0, "validator-9"), Some(pk));
        assert!(!service.known_pubkeys.contains(&pk));

        let second = service.refresh().await;
        assert!(second.is_empty());
        assert_eq!(fetches.load(Ordering::SeqCst), 1, "still denylisted: cache hit, no fetch");

        denied_now.store(false, Ordering::SeqCst);
        let third = service.refresh().await;
        assert_eq!(third.len(), 1, "clearing the denylist fetches and returns the key");
        assert_eq!(pubkey_of(&third[0]), pk);
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
        assert!(service.known_pubkeys.contains(&pk));
    }

    /// AC: `on_new_key` returning false evicts the id, so the next cycle fetches it again.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_rejected_key_evicts_its_id_and_is_fetched_again() {
        let interval = Duration::from_secs(30);
        let sk = SecretKey::generate();
        let pk = pubkey_of(&sk);
        let fetches = Arc::new(AtomicUsize::new(0));
        let provider = counting_raw("opaque-reject", "validator-7", &sk, Arc::clone(&fetches));
        let cancel = CancellationToken::new();
        let cancel_task = cancel.clone();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let service =
            RefreshService::for_test(vec![Arc::new(provider)], HashSet::new(), interval, cancel);

        let handle = tokio::spawn(async move {
            let rejected_once = AtomicBool::new(false);
            service
                .run(move |got| {
                    tx.try_send(pubkey_of(&got)).expect("offer channel accepts the key");
                    rejected_once.swap(true, Ordering::SeqCst)
                })
                .await
        });

        tokio::time::advance(interval).await;
        let first = offered_pubkey(&mut rx, interval).await;
        assert_eq!(first, pk);
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        tokio::time::advance(interval).await;
        let second = offered_pubkey(&mut rx, interval).await;
        assert_eq!(second, pk, "a rejected key is offered on the next cycle");
        assert_eq!(fetches.load(Ordering::SeqCst), 2);

        cancel_task.cancel();
        let service = handle.await.expect("run returns after cancel");
        assert!(service.known_pubkeys.contains(&pk), "the second offer is kept");
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk));
    }

    #[tokio::test]
    async fn a_rejected_key_evicts_its_id_in_every_provider() {
        let sk = SecretKey::generate();
        let fetches_a = Arc::new(AtomicUsize::new(0));
        let fetches_b = Arc::new(AtomicUsize::new(0));
        let a = counting_raw("a", "validator-a", &sk, Arc::clone(&fetches_a));
        let b = counting_raw("b", "validator-b", &sk, Arc::clone(&fetches_b));
        let mut service = fresh_service(vec![Arc::new(a), Arc::new(b)], HashSet::new(), None);

        assert_eq!(service.refresh().await.len(), 1);
        assert_eq!(service.known_ids.len(), 2, "each provider keeps its own id");

        service.forget_rejected_pubkey(&pubkey_of(&sk));
        assert!(service.known_ids.is_empty());

        assert_eq!(service.refresh().await.len(), 1);
        assert_eq!(fetches_a.load(Ordering::SeqCst), 2);
        assert_eq!(fetches_b.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_fetch_replaces_a_stale_cached_pubkey() {
        let sk = SecretKey::generate();
        let pk = pubkey_of(&sk);
        let provider = counting_raw("stale", "validator-7", &sk, Arc::new(AtomicUsize::new(0)));
        let mut service = fresh_service(vec![Arc::new(provider)], HashSet::new(), None);
        service
            .known_ids
            .insert((0, "validator-7".to_string()), CachedId { pubkey: [7; 48], listed: None });

        assert_eq!(service.refresh().await.len(), 1);
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk));
        assert_eq!(service.known_pubkeys, HashSet::from([pk]));
    }

    struct LogEvent {
        level: tracing::Level,
        fields: Vec<(String, String)>,
    }

    struct LogCapture {
        events: Arc<Mutex<Vec<LogEvent>>>,
    }

    struct LogVisitor {
        fields: Vec<(String, String)>,
    }

    impl Visit for LogVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.fields.push((field.name().to_string(), format!("{value:?}")));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.fields.push((field.name().to_string(), value.to_string()));
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for LogCapture {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut visitor = LogVisitor { fields: Vec::new() };
            event.record(&mut visitor);
            self.events
                .lock()
                .push(LogEvent { level: *event.metadata().level(), fields: visitor.fields });
        }
    }

    fn field_value<'a>(event: &'a LogEvent, name: &str) -> Option<&'a str> {
        event.fields.iter().find(|(key, _)| key == name).map(|(_, value)| value.trim_matches('"'))
    }

    /// AC: a decrypt failure is a warn, is not cached, and is fetched again.
    #[tokio::test(flavor = "current_thread")]
    async fn a_decrypt_failure_is_skipped_and_retried_next_cycle() {
        let password = Zeroizing::new("not-logged-keystore-password".to_string());
        let keystore_json = Zeroizing::new(r#"{"crypto":"not-logged-keystore-value"}"#.to_string());
        let broken = KeyMaterial::Keystore {
            keystore_json: keystore_json.clone(),
            password: password.clone(),
        };
        let err = crate::key_source_manager::convert_key_material("validator-7", broken)
            .expect_err("malformed keystore JSON");
        assert!(
            matches!(err, SecretProviderError::DecryptionFailed { ref id, .. } if id == "validator-7"),
            "decrypt failure is DecryptionFailed, got {err:?}"
        );

        let fetches = Arc::new(AtomicUsize::new(0));
        let provider = CountingProvider {
            inner: MockSecretProvider {
                name: "opaque-decrypt".to_string(),
                keys: vec![(
                    SecretKeyEntry { id: "validator-7".to_string(), pubkey_hex: None },
                    Ok(KeyMaterial::Keystore { keystore_json, password: password.clone() }),
                )],
                list_error: None,
            },
            fetches: Arc::clone(&fetches),
        };
        let events = Arc::new(Mutex::new(Vec::new()));
        let layer = LogCapture { events: Arc::clone(&events) };
        let subscriber = tracing_subscriber::registry().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        let mut service = fresh_service(vec![Arc::new(provider)], HashSet::new(), None);
        let first = service.refresh().await;
        let second = service.refresh().await;

        assert!(first.is_empty());
        assert!(second.is_empty());
        assert_eq!(fetches.load(Ordering::SeqCst), 2, "a decrypt failure is not cached");
        assert!(service.known_ids.is_empty());
        let captured = events.lock();
        let warn_count = captured
            .iter()
            .filter(|event| {
                event.level == tracing::Level::WARN
                    && field_value(event, "message") == Some("Key fetch failure")
            })
            .count();
        assert_eq!(warn_count, 2, "each failed decrypt warns once");
        assert!(
            captured
                .iter()
                .all(|event| event.fields.iter().all(|(_, value)| !value.contains("not-logged"))),
            "decrypt warn must not contain the keystore password or a keystore value"
        );
    }

    struct FailThenServe {
        bytes: Zeroizing<[u8; 32]>,
        fetches: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl SecretProvider for FailThenServe {
        fn name(&self) -> &str {
            "opaque-fetch-error"
        }

        async fn list_keys(&self) -> Result<Vec<SecretKeyEntry>, SecretProviderError> {
            Ok(vec![SecretKeyEntry { id: "validator-7".to_string(), pubkey_hex: None }])
        }

        async fn fetch_key(&self, _id: &str) -> Result<KeyMaterial, SecretProviderError> {
            let n = self.fetches.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                return Err(SecretProviderError::Provider("provider down".into()));
            }
            Ok(KeyMaterial::raw_key(&self.bytes))
        }
    }

    /// A fetch error is not cached, so the next cycle loads the key.
    #[tokio::test]
    async fn a_fetch_error_is_not_cached_and_is_retried_next_cycle() {
        let sk = SecretKey::generate();
        let pk = pubkey_of(&sk);
        let fetches = Arc::new(AtomicUsize::new(0));
        let provider =
            FailThenServe { bytes: Zeroizing::new(sk.to_bytes()), fetches: Arc::clone(&fetches) };
        let mut service = fresh_service(vec![Arc::new(provider)], HashSet::new(), None);

        let first = service.refresh().await;
        assert!(first.is_empty());
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        assert!(service.known_ids.is_empty(), "fetch error must not become a cache entry");

        let second = service.refresh().await;
        assert_eq!(second.len(), 1);
        assert_eq!(pubkey_of(&second[0]), pk);
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk));
    }

    struct TimeoutThenServe {
        bytes: Zeroizing<[u8; 32]>,
        fetches: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl SecretProvider for TimeoutThenServe {
        fn name(&self) -> &str {
            "opaque-timeout"
        }

        async fn list_keys(&self) -> Result<Vec<SecretKeyEntry>, SecretProviderError> {
            Ok(vec![SecretKeyEntry { id: "validator-7".to_string(), pubkey_hex: None }])
        }

        async fn fetch_key(&self, _id: &str) -> Result<KeyMaterial, SecretProviderError> {
            let n = self.fetches.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
            Ok(KeyMaterial::raw_key(&self.bytes))
        }
    }

    /// A fetch timeout is not cached. The next cycle fetches again. Paused clock only.
    #[tokio::test(start_paused = true)]
    async fn a_fetch_timeout_is_not_cached_and_is_retried_next_cycle() {
        let sk = SecretKey::generate();
        let pk = pubkey_of(&sk);
        let fetches = Arc::new(AtomicUsize::new(0));
        let provider = TimeoutThenServe {
            bytes: Zeroizing::new(sk.to_bytes()),
            fetches: Arc::clone(&fetches),
        };
        let mut service = fresh_service(vec![Arc::new(provider)], HashSet::new(), None)
            .with_fetch_timeout(Duration::from_secs(5));

        let first = service.refresh().await;
        assert!(first.is_empty());
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        assert!(service.known_ids.is_empty(), "timeout must not become a cache entry");

        let second = service.refresh().await;
        assert_eq!(second.len(), 1);
        assert_eq!(pubkey_of(&second[0]), pk);
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
    }

    struct RotatingId {
        bytes: Arc<Mutex<Zeroizing<[u8; 32]>>>,
        fetches: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl SecretProvider for RotatingId {
        fn name(&self) -> &str {
            "opaque-rotate"
        }

        async fn list_keys(&self) -> Result<Vec<SecretKeyEntry>, SecretProviderError> {
            Ok(vec![SecretKeyEntry { id: "validator-7".to_string(), pubkey_hex: None }])
        }

        async fn fetch_key(&self, _id: &str) -> Result<KeyMaterial, SecretProviderError> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            let bytes = self.bytes.lock().clone();
            Ok(KeyMaterial::raw_key(&bytes))
        }
    }

    /// A new key under an already cached id is not fetched. Rotation waits for restart.
    #[tokio::test]
    async fn a_changed_secret_version_under_the_same_id_is_not_refetched() {
        let sk1 = SecretKey::generate();
        let sk2 = SecretKey::generate();
        let pk1 = pubkey_of(&sk1);
        let pk2 = pubkey_of(&sk2);
        let bytes = Arc::new(Mutex::new(Zeroizing::new(sk1.to_bytes())));
        let fetches = Arc::new(AtomicUsize::new(0));
        let provider = RotatingId { bytes: Arc::clone(&bytes), fetches: Arc::clone(&fetches) };
        let mut service = fresh_service(vec![Arc::new(provider)], HashSet::new(), None);

        let first = service.refresh().await;
        assert_eq!(first.len(), 1);
        assert_eq!(pubkey_of(&first[0]), pk1);
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        *bytes.lock() = Zeroizing::new(sk2.to_bytes());
        let second = service.refresh().await;
        assert!(second.is_empty(), "refresh does not detect a same-id rotation");
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk1));
        assert!(!service.known_pubkeys.contains(&pk2));
    }

    /// The listed `pubkey_hex` of `validator-7` and the key bytes that `fetch_key` serves.
    type Listed = (String, Zeroizing<[u8; 32]>);

    struct ListedRotation {
        listed: Arc<Mutex<Listed>>,
        fetches: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl SecretProvider for ListedRotation {
        fn name(&self) -> &str {
            "listed-rotation"
        }

        async fn list_keys(&self) -> Result<Vec<SecretKeyEntry>, SecretProviderError> {
            let pubkey_hex = self.listed.lock().0.clone();
            Ok(vec![SecretKeyEntry { id: "validator-7".to_string(), pubkey_hex: Some(pubkey_hex) }])
        }

        async fn fetch_key(&self, _id: &str) -> Result<KeyMaterial, SecretProviderError> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            Ok(KeyMaterial::raw_key(&self.listed.lock().1))
        }
    }

    fn listed_as(pubkey_hex: &str, sk: &SecretKey) -> Listed {
        (pubkey_hex.to_string(), Zeroizing::new(sk.to_bytes()))
    }

    fn listed_with_pubkey(sk: &SecretKey) -> Listed {
        listed_as(&format!("0x{}", hex::encode(pubkey_of(sk))), sk)
    }

    fn listed_rotation_service(
        listed: Listed,
    ) -> (RefreshService, Arc<Mutex<Listed>>, Arc<AtomicUsize>) {
        listed_rotation_service_with(listed, HashSet::new(), None)
    }

    fn listed_rotation_service_with(
        listed: Listed,
        known: HashSet<[u8; 48]>,
        deny: Option<DenylistCheck>,
    ) -> (RefreshService, Arc<Mutex<Listed>>, Arc<AtomicUsize>) {
        let listed = Arc::new(Mutex::new(listed));
        let fetches = Arc::new(AtomicUsize::new(0));
        let provider =
            ListedRotation { listed: Arc::clone(&listed), fetches: Arc::clone(&fetches) };
        (fresh_service(vec![Arc::new(provider)], known, deny), listed, fetches)
    }

    fn hex_of(pubkey: [u8; 48]) -> String {
        format!("0x{}", hex::encode(pubkey))
    }

    fn deny_only(denied: [u8; 48]) -> Option<DenylistCheck> {
        Some(Arc::new(move |pk: &[u8; 48]| *pk == denied))
    }

    /// A listing that gives a new pubkey under a cached id makes the cache entry stale.
    #[tokio::test]
    async fn a_new_listed_pubkey_under_a_cached_id_is_fetched() {
        let sk_a = SecretKey::generate();
        let sk_b = SecretKey::generate();
        let pk_a = pubkey_of(&sk_a);
        let pk_b = pubkey_of(&sk_b);
        let (mut service, listed, fetches) = listed_rotation_service(listed_with_pubkey(&sk_a));

        let first = service.refresh().await;
        assert_eq!(first.len(), 1);
        assert_eq!(pubkey_of(&first[0]), pk_a);
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk_a));

        *listed.lock() = listed_with_pubkey(&sk_b);
        let second = service.refresh().await;
        assert_eq!(second.len(), 1, "the new listed pubkey is fetched and returned");
        assert_eq!(pubkey_of(&second[0]), pk_b);
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk_b));
        assert!(service.known_pubkeys.contains(&pk_a), "the old key stays loaded");

        let third = service.refresh().await;
        assert!(third.is_empty());
        assert_eq!(fetches.load(Ordering::SeqCst), 2, "the new pubkey is known: no fetch");
    }

    /// Guard against over-eviction: a listing that gives the cached pubkey keeps the
    /// cache entry. It passes without the fix too.
    #[tokio::test]
    async fn a_cached_id_listed_with_the_same_pubkey_stays_cached() {
        let sk = SecretKey::generate();
        let pk = pubkey_of(&sk);
        let (mut service, _listed, fetches) = listed_rotation_service(listed_with_pubkey(&sk));

        assert_eq!(service.refresh().await.len(), 1);
        assert!(service.refresh().await.is_empty());

        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk));
    }

    /// Guard against over-eviction: a listed `pubkey_hex` that does not parse gives no
    /// pubkey, so the cache entry stays. It passes without the fix too.
    #[tokio::test]
    async fn a_cached_id_listed_with_an_unparseable_pubkey_stays_cached() {
        let sk = SecretKey::generate();
        let pk = pubkey_of(&sk);
        let (mut service, _listed, fetches) =
            listed_rotation_service(listed_as("0xnot-a-pubkey", &sk));

        assert_eq!(service.refresh().await.len(), 1);
        assert!(service.refresh().await.is_empty());

        assert_eq!(fetches.load(Ordering::SeqCst), 1, "the second cycle is a cache hit");
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk));
    }

    /// A rotation away from a cached key that is denylisted, and not loaded, fetches the new key.
    #[tokio::test]
    async fn a_new_listed_pubkey_replaces_a_denylisted_cached_id() {
        let sk_a = SecretKey::generate();
        let sk_b = SecretKey::generate();
        let pk_a = pubkey_of(&sk_a);
        let pk_b = pubkey_of(&sk_b);
        let (mut service, listed, fetches) = listed_rotation_service_with(
            listed_as("0xnot-a-pubkey", &sk_a),
            HashSet::new(),
            deny_only(pk_a),
        );

        assert!(service.refresh().await.is_empty(), "a denylisted key is not returned");
        assert!(service.refresh().await.is_empty());
        assert_eq!(fetches.load(Ordering::SeqCst), 1, "a denylisted cached id is not fetched");
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk_a));
        assert!(!service.known_pubkeys.contains(&pk_a));

        *listed.lock() = listed_with_pubkey(&sk_b);
        let rotated = service.refresh().await;
        assert_eq!(rotated.len(), 1, "the new listed pubkey is fetched and returned");
        assert_eq!(pubkey_of(&rotated[0]), pk_b);
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk_b));
    }

    /// A rotation onto a denylisted listed pubkey is skipped before `fetch_key`.
    #[tokio::test]
    async fn a_new_listed_pubkey_that_is_denylisted_is_not_fetched() {
        let sk_a = SecretKey::generate();
        let sk_b = SecretKey::generate();
        let pk_a = pubkey_of(&sk_a);
        let pk_b = pubkey_of(&sk_b);
        let (mut service, listed, fetches) = listed_rotation_service_with(
            listed_with_pubkey(&sk_a),
            HashSet::new(),
            deny_only(pk_b),
        );
        assert_eq!(service.refresh().await.len(), 1);

        *listed.lock() = listed_with_pubkey(&sk_b);
        assert!(service.refresh().await.is_empty(), "a denylisted key is not returned");
        assert!(service.refresh().await.is_empty());

        assert_eq!(fetches.load(Ordering::SeqCst), 1, "a denylisted listed pubkey is not fetched");
        assert_eq!(service.cached_pubkey(0, "validator-7"), None, "the stale entry is gone");
        assert!(!service.known_pubkeys.contains(&pk_b));
        assert!(service.known_pubkeys.contains(&pk_a), "the old key stays loaded");
    }

    /// A rotation onto a listed pubkey that is already loaded is skipped without a fetch.
    #[tokio::test]
    async fn a_new_listed_pubkey_that_is_known_is_not_fetched() {
        let sk_a = SecretKey::generate();
        let sk_b = SecretKey::generate();
        let pk_b = pubkey_of(&sk_b);
        let (mut service, listed, fetches) =
            listed_rotation_service_with(listed_with_pubkey(&sk_a), HashSet::from([pk_b]), None);
        assert_eq!(service.refresh().await.len(), 1);

        *listed.lock() = listed_with_pubkey(&sk_b);
        assert!(service.refresh().await.is_empty(), "a known key is not returned");
        assert!(service.refresh().await.is_empty());

        assert_eq!(fetches.load(Ordering::SeqCst), 1, "a known listed pubkey is not fetched");
        assert_eq!(service.cached_pubkey(0, "validator-7"), None, "the stale entry is gone");
    }

    /// A listed pubkey that names another key is fetched once, and again only when the
    /// listing changes. An unchanged listing does not cause a fetch and a decrypt each cycle.
    #[tokio::test]
    async fn a_listed_pubkey_that_names_another_key_is_fetched_only_when_the_listing_changes() {
        let sk = SecretKey::generate();
        let pk = pubkey_of(&sk);
        let wrong_b = pubkey_of(&SecretKey::generate());
        let wrong_c = pubkey_of(&SecretKey::generate());
        let (mut service, listed, fetches) =
            listed_rotation_service(listed_as(&hex_of(wrong_b), &sk));

        let first = service.refresh().await;
        assert_eq!(first.len(), 1);
        assert_eq!(pubkey_of(&first[0]), pk);
        assert!(service.refresh().await.is_empty());
        assert_eq!(fetches.load(Ordering::SeqCst), 1, "an unchanged listing is a cache hit");
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk));

        *listed.lock() = listed_as(&hex_of(wrong_c), &sk);
        assert!(service.refresh().await.is_empty());
        assert_eq!(fetches.load(Ordering::SeqCst), 2, "a changed listing is fetched once");
        assert!(service.refresh().await.is_empty());
        assert_eq!(fetches.load(Ordering::SeqCst), 2);

        *listed.lock() = listed_with_pubkey(&sk);
        assert!(service.refresh().await.is_empty());
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            2,
            "a listing of the cached pubkey is a cache hit"
        );
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk));
    }

    /// A listing that names another key, then the cached key, then a new key: the
    /// listing of the cached key replaces the remembered listing, so the new key is fetched.
    #[tokio::test]
    async fn a_rotation_after_a_listing_returns_to_the_cached_pubkey_is_fetched() {
        let sk_a = SecretKey::generate();
        let sk_b = SecretKey::generate();
        let pk_a = pubkey_of(&sk_a);
        let pk_b = pubkey_of(&sk_b);
        let (mut service, listed, fetches) =
            listed_rotation_service(listed_as(&hex_of(pk_b), &sk_a));

        let first = service.refresh().await;
        assert_eq!(first.len(), 1);
        assert_eq!(pubkey_of(&first[0]), pk_a);

        *listed.lock() = listed_with_pubkey(&sk_a);
        assert!(service.refresh().await.is_empty());
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            1,
            "a listing of the cached pubkey is a cache hit"
        );

        *listed.lock() = listed_with_pubkey(&sk_b);
        let rotated = service.refresh().await;
        assert_eq!(rotated.len(), 1, "the new listed pubkey is fetched and returned");
        assert_eq!(pubkey_of(&rotated[0]), pk_b);
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk_b));
    }

    /// A listing whose `pubkey_hex` does not parse keeps the remembered listing, so the
    /// same listing that names another key again is still a cache hit.
    #[tokio::test]
    async fn an_unparseable_listing_keeps_the_remembered_listed_pubkey() {
        let sk = SecretKey::generate();
        let wrong = pubkey_of(&SecretKey::generate());
        let (mut service, listed, fetches) =
            listed_rotation_service(listed_as(&hex_of(wrong), &sk));
        assert_eq!(service.refresh().await.len(), 1);

        *listed.lock() = listed_as("0xnot-a-pubkey", &sk);
        assert!(service.refresh().await.is_empty());
        *listed.lock() = listed_as(&hex_of(wrong), &sk);
        assert!(service.refresh().await.is_empty());

        assert_eq!(fetches.load(Ordering::SeqCst), 1, "the listing did not change: no fetch");
    }

    struct ListToggle {
        bytes: Zeroizing<[u8; 32]>,
        fail_list: Arc<AtomicBool>,
        fetches: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl SecretProvider for ListToggle {
        fn name(&self) -> &str {
            "opaque-list-fail"
        }

        async fn list_keys(&self) -> Result<Vec<SecretKeyEntry>, SecretProviderError> {
            if self.fail_list.load(Ordering::SeqCst) {
                return Err(SecretProviderError::Provider("list failed".into()));
            }
            Ok(vec![SecretKeyEntry { id: "validator-7".to_string(), pubkey_hex: None }])
        }

        async fn fetch_key(&self, _id: &str) -> Result<KeyMaterial, SecretProviderError> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            Ok(KeyMaterial::raw_key(&self.bytes))
        }
    }

    /// `list_keys` failing does not insert and does not evict. The id stays cached.
    #[tokio::test]
    async fn a_list_keys_failure_does_not_drop_a_cached_id() {
        let sk = SecretKey::generate();
        let pk = pubkey_of(&sk);
        let fail_list = Arc::new(AtomicBool::new(false));
        let fetches = Arc::new(AtomicUsize::new(0));
        let provider = ListToggle {
            bytes: Zeroizing::new(sk.to_bytes()),
            fail_list: Arc::clone(&fail_list),
            fetches: Arc::clone(&fetches),
        };
        let mut service = fresh_service(vec![Arc::new(provider)], HashSet::new(), None);

        let first = service.refresh().await;
        assert_eq!(first.len(), 1);
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        fail_list.store(true, Ordering::SeqCst);
        let during_outage = service.refresh().await;
        assert!(during_outage.is_empty());
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk));

        fail_list.store(false, Ordering::SeqCst);
        let after = service.refresh().await;
        assert!(after.is_empty());
        assert_eq!(fetches.load(Ordering::SeqCst), 1, "list failure must not evict the id");
    }

    struct OverlappingFetches {
        keys: Vec<ListedRaw>,
        fetches: Arc<AtomicUsize>,
        started: Arc<AtomicUsize>,
        gate: Arc<tokio::sync::watch::Sender<bool>>,
    }

    #[async_trait]
    impl SecretProvider for OverlappingFetches {
        fn name(&self) -> &str {
            "opaque-concurrent"
        }

        async fn list_keys(&self) -> Result<Vec<SecretKeyEntry>, SecretProviderError> {
            Ok(self
                .keys
                .iter()
                .map(|entry| SecretKeyEntry { id: entry.id.clone(), pubkey_hex: None })
                .collect())
        }

        async fn fetch_key(&self, id: &str) -> Result<KeyMaterial, SecretProviderError> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            let mut rx = self.gate.subscribe();
            let n = self.started.fetch_add(1, Ordering::SeqCst) + 1;
            if n == self.keys.len() {
                self.gate.send(true).expect("watch channel is open");
            }
            while !*rx.borrow() {
                rx.changed().await.expect("watch channel stays open");
            }
            let bytes = self
                .keys
                .iter()
                .find(|entry| entry.id == id)
                .map(|entry| entry.bytes.clone())
                .expect("listed id is fetchable");
            Ok(KeyMaterial::raw_key(&bytes))
        }
    }

    /// One cycle's fetch fan-out is concurrent. Every success is cached for the next cycle.
    ///
    /// `RefreshService::refresh` takes `&mut self`, so two cycles cannot overlap.
    /// The concurrent path is the bounded `fetch_key` fan-out inside one cycle.
    #[tokio::test(flavor = "current_thread")]
    async fn concurrent_fetches_in_one_cycle_are_all_cached() {
        let mut expected = HashSet::new();
        let mut keys = Vec::new();
        for i in 0..4 {
            let sk = SecretKey::generate();
            expected.insert(pubkey_of(&sk));
            keys.push(ListedRaw { id: format!("id-{i}"), bytes: Zeroizing::new(sk.to_bytes()) });
        }
        let fetches = Arc::new(AtomicUsize::new(0));
        let (gate, _rx) = tokio::sync::watch::channel(false);
        let provider = OverlappingFetches {
            keys,
            fetches: Arc::clone(&fetches),
            started: Arc::new(AtomicUsize::new(0)),
            gate: Arc::new(gate),
        };
        let mut service =
            fresh_service(vec![Arc::new(provider)], HashSet::new(), None).with_fetch_concurrency(4);

        let first = service.refresh().await;
        let got: HashSet<_> = first.iter().map(pubkey_of).collect();
        assert_eq!(got, expected);
        assert_eq!(fetches.load(Ordering::SeqCst), 4);
        assert_eq!(service.known_ids.len(), 4);

        let second = service.refresh().await;
        assert!(second.is_empty());
        assert_eq!(fetches.load(Ordering::SeqCst), 4, "every concurrent id is cached");
    }

    struct ListedRaw {
        id: String,
        bytes: Zeroizing<[u8; 32]>,
    }

    struct MutableOpaqueList {
        entries: Arc<Mutex<Vec<ListedRaw>>>,
        fetches: Arc<AtomicUsize>,
        fetched_ids: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl SecretProvider for MutableOpaqueList {
        fn name(&self) -> &str {
            "opaque-mutable"
        }

        async fn list_keys(&self) -> Result<Vec<SecretKeyEntry>, SecretProviderError> {
            Ok(self
                .entries
                .lock()
                .iter()
                .map(|entry| SecretKeyEntry { id: entry.id.clone(), pubkey_hex: None })
                .collect())
        }

        async fn fetch_key(&self, id: &str) -> Result<KeyMaterial, SecretProviderError> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            self.fetched_ids.lock().push(id.to_string());
            let bytes = self
                .entries
                .lock()
                .iter()
                .find(|entry| entry.id == id)
                .map(|entry| entry.bytes.clone())
                .expect("listed id is fetchable");
            Ok(KeyMaterial::raw_key(&bytes))
        }
    }

    /// A newly listed opaque id is fetched even when a sibling id is already cached.
    #[tokio::test]
    async fn a_new_sibling_id_is_fetched_while_the_cached_id_is_not() {
        let sk_old = SecretKey::generate();
        let sk_new = SecretKey::generate();
        let pk_new = pubkey_of(&sk_new);
        let entries = Arc::new(Mutex::new(vec![ListedRaw {
            id: "validator-7".to_string(),
            bytes: Zeroizing::new(sk_old.to_bytes()),
        }]));
        let fetches = Arc::new(AtomicUsize::new(0));
        let fetched_ids = Arc::new(Mutex::new(Vec::new()));
        let provider = MutableOpaqueList {
            entries: Arc::clone(&entries),
            fetches: Arc::clone(&fetches),
            fetched_ids: Arc::clone(&fetched_ids),
        };
        let mut service = fresh_service(vec![Arc::new(provider)], HashSet::new(), None);

        let first = service.refresh().await;
        assert_eq!(first.len(), 1);
        assert_eq!(pubkey_of(&first[0]), pubkey_of(&sk_old));

        entries.lock().push(ListedRaw {
            id: "validator-8".to_string(),
            bytes: Zeroizing::new(sk_new.to_bytes()),
        });
        fetched_ids.lock().clear();
        let second = service.refresh().await;
        assert_eq!(second.len(), 1);
        assert_eq!(pubkey_of(&second[0]), pk_new);
        assert_eq!(fetched_ids.lock().as_slice(), ["validator-8"]);
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
    }

    /// A successful listing without a cached id evicts it. Listed again, the id is fetched again.
    #[tokio::test]
    async fn an_id_omitted_from_a_later_listing_is_evicted() {
        let listed = |sk: &SecretKey| ListedRaw {
            id: "validator-7".to_string(),
            bytes: Zeroizing::new(sk.to_bytes()),
        };
        let [known, denied, recreated] = [(); 3].map(|()| SecretKey::generate());
        let denied_pk = pubkey_of(&denied);
        let entries = Arc::new(Mutex::new(vec![listed(&known)]));
        let provider = MutableOpaqueList {
            entries: Arc::clone(&entries),
            fetches: Arc::new(AtomicUsize::new(0)),
            fetched_ids: Arc::new(Mutex::new(Vec::new())),
        };
        let deny: DenylistCheck = Arc::new(move |pk| *pk == denied_pk);
        let mut service = fresh_service(vec![Arc::new(provider)], HashSet::new(), Some(deny));
        assert_eq!(service.refresh().await.len(), 1);

        for (relisted, new_keys) in
            [(&known, vec![]), (&denied, vec![]), (&recreated, vec![pubkey_of(&recreated)])]
        {
            entries.lock().clear();
            assert!(service.refresh().await.is_empty());
            assert!(service.known_ids.is_empty());

            entries.lock().push(listed(relisted));
            let offered: Vec<_> = service.refresh().await.iter().map(pubkey_of).collect();
            assert_eq!(offered, new_keys);
            assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pubkey_of(relisted)));
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_refresh_logs_how_many_ids_it_skips() {
        let sk = SecretKey::generate();
        let provider = counting_raw("skip", "validator-7", &sk, Arc::new(AtomicUsize::new(0)));
        let mut service = fresh_service(vec![Arc::new(provider)], HashSet::new(), None);
        let events = Arc::new(Mutex::new(Vec::new()));
        let layer = LogCapture { events: Arc::clone(&events) };
        let _guard = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));
        tracing::callsite::rebuild_interest_cache();

        service.refresh().await;
        service.refresh().await;

        let skipped: Vec<_> = events
            .lock()
            .iter()
            .filter(|event| {
                field_value(event, "message").is_some_and(|m| m.starts_with("Skipped listed ids"))
            })
            .map(|event| field_value(event, "skipped").map(str::to_string))
            .collect();
        assert_eq!(skipped, [Some("1".to_string())], "only the second refresh skips an id");
    }

    // ── W4-K3c: decrypt cap interacts with the id cache ───────────────────

    struct CountProbe(Arc<AtomicUsize>);

    impl DecryptProbe for CountProbe {
        fn before_convert(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct ParkProbe {
        arrived: tokio::sync::watch::Sender<usize>,
        gate: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
        runtime_thread: std::thread::ThreadId,
    }

    impl DecryptProbe for ParkProbe {
        fn before_convert(&self) {
            if std::thread::current().id() == self.runtime_thread {
                return;
            }
            self.arrived.send_modify(|count| *count += 1);
            let (lock, cv) = &*self.gate;
            let mut open = lock.lock().unwrap_or_else(|err| err.into_inner());
            while !*open {
                open = cv.wait(open).unwrap_or_else(|err| err.into_inner());
            }
        }
    }

    struct RefreshGate {
        gate: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    }

    impl Drop for RefreshGate {
        fn drop(&mut self) {
            let (lock, cv) = &*self.gate;
            let mut open = lock.lock().unwrap_or_else(|err| err.into_inner());
            *open = true;
            cv.notify_all();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_cached_id_skips_decrypt() {
        let sk = SecretKey::generate();
        let fetches = Arc::new(AtomicUsize::new(0));
        let provider = counting_raw("cache-skip-decrypt", "validator-7", &sk, Arc::clone(&fetches));
        assert_a_cached_id_skips_decrypt(provider, &sk, &fetches).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_cached_keystore_id_skips_decrypt() {
        let sk = SecretKey::generate();
        let fetches = Arc::new(AtomicUsize::new(0));
        let provider = CountingProvider {
            inner: MockSecretProvider {
                name: "cache-skip-keystore".to_string(),
                keys: vec![(
                    SecretKeyEntry { id: "validator-7".to_string(), pubkey_hex: None },
                    Ok(cheap_scrypt_keystore(&sk, "cache-password")),
                )],
                list_error: None,
            },
            fetches: Arc::clone(&fetches),
        };
        assert_a_cached_id_skips_decrypt(provider, &sk, &fetches).await;
    }

    async fn assert_a_cached_id_skips_decrypt(
        provider: impl SecretProvider + 'static,
        sk: &SecretKey,
        fetches: &AtomicUsize,
    ) {
        let pk = pubkey_of(sk);
        let converts = Arc::new(AtomicUsize::new(0));
        let limiter = DecryptLimiter::new(DEFAULT_DECRYPT_CONCURRENCY)
            .with_probe(Arc::new(CountProbe(Arc::clone(&converts))));
        let mut service = fresh_service(vec![Arc::new(provider)], HashSet::new(), None)
            .with_decrypt_limiter(limiter);

        let first = service.refresh().await;
        assert_eq!(first.len(), 1);
        assert_eq!(pubkey_of(&first[0]), pk);
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        assert_eq!(converts.load(Ordering::SeqCst), 1);

        let second = service.refresh().await;
        assert!(second.is_empty());
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        assert_eq!(converts.load(Ordering::SeqCst), 1);
        assert_eq!(service.cached_pubkey(0, "validator-7"), Some(pk));
    }

    struct MixEntry {
        id: String,
        body: MixBody,
    }

    enum MixBody {
        Raw(Zeroizing<[u8; 32]>),
        Broken,
    }

    struct MixProvider {
        entries: Arc<Mutex<Vec<MixEntry>>>,
        fetched: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl SecretProvider for MixProvider {
        fn name(&self) -> &str {
            "mix-cycle"
        }

        async fn list_keys(&self) -> Result<Vec<SecretKeyEntry>, SecretProviderError> {
            Ok(self
                .entries
                .lock()
                .iter()
                .map(|entry| SecretKeyEntry { id: entry.id.clone(), pubkey_hex: None })
                .collect())
        }

        async fn fetch_key(&self, id: &str) -> Result<KeyMaterial, SecretProviderError> {
            self.fetched.lock().push(id.to_string());
            let body = self
                .entries
                .lock()
                .iter()
                .find(|entry| entry.id == id)
                .map(|entry| match &entry.body {
                    MixBody::Raw(bytes) => KeyMaterial::raw_key(bytes),
                    MixBody::Broken => KeyMaterial::Keystore {
                        keystore_json: Zeroizing::new("{".to_string()),
                        password: Zeroizing::new("mix-not-logged".to_string()),
                    },
                })
                .expect("listed id is fetchable");
            Ok(body)
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn one_cycle_mixes_cached_new_and_failing_ids() {
        let sk_cached = SecretKey::generate();
        let sk_new = SecretKey::generate();
        let pk_cached = pubkey_of(&sk_cached);
        let pk_new = pubkey_of(&sk_new);
        let entries = Arc::new(Mutex::new(vec![MixEntry {
            id: "cached-id".to_string(),
            body: MixBody::Raw(Zeroizing::new(sk_cached.to_bytes())),
        }]));
        let fetched = Arc::new(Mutex::new(Vec::new()));
        let converts = Arc::new(AtomicUsize::new(0));
        let provider = MixProvider { entries: Arc::clone(&entries), fetched: Arc::clone(&fetched) };
        let limiter = DecryptLimiter::new(DEFAULT_DECRYPT_CONCURRENCY)
            .with_probe(Arc::new(CountProbe(Arc::clone(&converts))));
        let mut service = fresh_service(vec![Arc::new(provider)], HashSet::new(), None)
            .with_decrypt_limiter(limiter);

        let first = service.refresh().await;
        assert_eq!(first.len(), 1);
        assert_eq!(converts.load(Ordering::SeqCst), 1);
        assert_eq!(service.cached_pubkey(0, "cached-id"), Some(pk_cached));

        entries.lock().push(MixEntry {
            id: "new-id".to_string(),
            body: MixBody::Raw(Zeroizing::new(sk_new.to_bytes())),
        });
        entries.lock().push(MixEntry { id: "broken-id".to_string(), body: MixBody::Broken });
        fetched.lock().clear();

        let second = service.refresh().await;
        assert_eq!(second.len(), 1);
        assert_eq!(pubkey_of(&second[0]), pk_new);
        let fetched_ids: HashSet<String> = fetched.lock().iter().cloned().collect();
        assert_eq!(fetched_ids, HashSet::from(["new-id".to_string(), "broken-id".to_string()]));
        assert_eq!(converts.load(Ordering::SeqCst), 3);
        assert_eq!(service.cached_pubkey(0, "cached-id"), Some(pk_cached));
        assert_eq!(service.cached_pubkey(0, "new-id"), Some(pk_new));
        assert_eq!(service.cached_pubkey(0, "broken-id"), None);
        assert!(service.known_pubkeys.contains(&pk_cached));
        assert!(service.known_pubkeys.contains(&pk_new));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn dropping_refresh_during_decrypt_releases_permits_without_admission() {
        let runtime_thread = std::thread::current().id();
        let (tx, mut rx) = tokio::sync::watch::channel(0usize);
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let probe = ParkProbe { arrived: tx, gate: Arc::clone(&gate), runtime_thread };
        let limiter = DecryptLimiter::new(DEFAULT_DECRYPT_CONCURRENCY).with_probe(Arc::new(probe));
        let observed = limiter.clone();
        let sk_a = SecretKey::generate();
        let sk_b = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "drop-refresh".to_string(),
            keys: vec![make_raw_key_entry("a", &sk_a), make_raw_key_entry("b", &sk_b)],
            list_error: None,
        };
        let mut service = fresh_service(vec![Arc::new(provider)], HashSet::new(), None)
            .with_decrypt_limiter(limiter);
        let guard = RefreshGate { gate };

        let parked = tokio::time::timeout(Duration::from_secs(30), async {
            let mut refresh = std::pin::pin!(service.refresh());
            tokio::select! {
                _ = rx.wait_for(|count| *count >= 2) => {}
                _ = refresh.as_mut() => panic!("refresh finished before decrypts parked"),
            }
            assert!(*rx.borrow() >= 2);
            // `refresh` drops with this block, before `guard` opens the gate.
        })
        .await;
        drop(guard);
        parked.expect("refresh park hang guard");

        let released = tokio::time::timeout(Duration::from_secs(30), async {
            let first = observed.acquire().await.expect("pool stays open");
            let second = observed.acquire().await.expect("pool stays open");
            drop(first);
            drop(second);
        })
        .await;
        assert!(released.is_ok());
        assert!(service.known_ids.is_empty());
        assert!(service.known_pubkeys.is_empty());

        let admitted = tokio::time::timeout(Duration::from_secs(30), service.refresh())
            .await
            .expect("replay hang guard");
        let got: HashSet<_> = admitted.iter().map(pubkey_of).collect();
        assert_eq!(got, HashSet::from([pubkey_of(&sk_a), pubkey_of(&sk_b)]),);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn dropping_refresh_keeps_decrypt_permits_until_the_blocking_body_returns() {
        let runtime_thread = std::thread::current().id();
        let (tx, mut rx) = tokio::sync::watch::channel(0usize);
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let probe = Arc::new(ParkProbe { arrived: tx, gate: Arc::clone(&gate), runtime_thread });
        let limiter =
            DecryptLimiter::new(DEFAULT_DECRYPT_CONCURRENCY).with_probe(Arc::clone(&probe) as _);
        let observed = limiter.clone();
        let sk_a = SecretKey::generate();
        let sk_b = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "permit-held-across-abort".to_string(),
            keys: vec![make_raw_key_entry("a", &sk_a), make_raw_key_entry("b", &sk_b)],
            list_error: None,
        };
        let mut service = fresh_service(vec![Arc::new(provider)], HashSet::new(), None)
            .with_decrypt_limiter(limiter);
        let guard = RefreshGate { gate: Arc::clone(&gate) };
        let probe_handles = Arc::strong_count(&probe);

        // The refresh future drops with this block, while `guard` still holds the
        // gate shut. The per-entry tasks abort here; they are not dropped yet.
        {
            let refresh = service.refresh();
            tokio::pin!(refresh);
            tokio::time::timeout(Duration::from_secs(30), async {
                tokio::select! {
                    _ = rx.wait_for(|count| *count >= DEFAULT_DECRYPT_CONCURRENCY) => {}
                    _ = refresh.as_mut() => panic!("refresh finished before decrypts parked"),
                }
            })
            .await
            .expect("refresh park hang guard");
            assert!(*rx.borrow() >= DEFAULT_DECRYPT_CONCURRENCY);
            assert_eq!(observed.available_permits(), 0);
        }

        // A reaped per-entry task drops its limiter clone. Each parked blocking
        // body keeps its own probe clone until the gate opens.
        let reaped = probe_handles + DEFAULT_DECRYPT_CONCURRENCY;
        tokio::time::timeout(Duration::from_secs(30), async {
            while Arc::strong_count(&probe) != reaped {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the aborted per-entry tasks are reaped");

        {
            let (lock, _) = &*gate;
            let open = lock.lock().unwrap_or_else(|err| err.into_inner());
            assert!(!*open);
        }
        assert_eq!(
            observed.available_permits(),
            0,
            "decrypt permit stays in the blocking closure after the refresh is dropped"
        );

        drop(guard);

        tokio::time::timeout(Duration::from_secs(30), async {
            let mut held = Vec::with_capacity(DEFAULT_DECRYPT_CONCURRENCY);
            for _ in 0..DEFAULT_DECRYPT_CONCURRENCY {
                held.push(observed.acquire().await.expect("pool stays open"));
            }
            drop(held);
        })
        .await
        .expect("permits return after the blocking body finishes");
        assert_eq!(observed.available_permits(), DEFAULT_DECRYPT_CONCURRENCY);
    }

    // ── #1166: a cancel ends `run` during a refresh ───────────────────────

    /// Counts the tasks that wait for a decrypt permit.
    struct QueueProbe(tokio::sync::watch::Sender<isize>);

    impl DecryptProbe for QueueProbe {
        fn queued(&self, delta: isize) {
            self.0.send_modify(|queued| *queued += delta);
        }
    }

    /// Run `service` on a spawned task and record each pubkey it offers.
    fn spawn_run(
        service: RefreshService,
        offered: Arc<Mutex<Vec<[u8; 48]>>>,
    ) -> tokio::task::JoinHandle<RefreshService> {
        tokio::spawn(service.run(move |sk| {
            offered.lock().push(pubkey_of(&sk));
            true
        }))
    }

    /// The service that `run` returns, or `None` if `run` cannot end without
    /// more input. Use it only on a `current_thread` runtime with a paused
    /// clock. There the clock moves only when no task can run, and Tokio holds
    /// it while a `spawn_blocking` task is in flight (`BlockingSchedule`
    /// inhibits auto-advance on a `current_thread` runtime, not on a
    /// multi-thread runtime). So the sleep ends only when `run` waits for
    /// input that does not come.
    async fn run_ends_without_more_input(
        run: &mut tokio::task::JoinHandle<RefreshService>,
    ) -> Option<RefreshService> {
        tokio::select! {
            biased;
            joined = run => Some(joined.expect("run does not panic")),
            _ = tokio::time::sleep(Duration::from_secs(24 * 3600)) => None,
        }
    }

    fn pubkeys(keys: &[SecretKey]) -> HashSet<[u8; 48]> {
        keys.iter().map(pubkey_of).collect()
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_cancel_ends_run_while_a_refresh_waits_for_a_decrypt_permit() {
        let (tx, mut queued) = tokio::sync::watch::channel(0isize);
        let limiter =
            DecryptLimiter::new(DEFAULT_DECRYPT_CONCURRENCY).with_probe(Arc::new(QueueProbe(tx)));
        let observed = limiter.clone();
        let mut held = Vec::with_capacity(DEFAULT_DECRYPT_CONCURRENCY);
        for _ in 0..DEFAULT_DECRYPT_CONCURRENCY {
            held.push(observed.acquire().await.expect("pool is open"));
        }
        let sk_a = SecretKey::generate();
        let sk_b = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "cancel-in-permit-wait".to_string(),
            keys: vec![make_raw_key_entry("a", &sk_a), make_raw_key_entry("b", &sk_b)],
            list_error: None,
        };
        let cancel = CancellationToken::new();
        let service = RefreshService::for_test(
            vec![Arc::new(provider)],
            HashSet::new(),
            Duration::from_secs(1),
            cancel.clone(),
        )
        .with_decrypt_limiter(limiter);
        let offered = Arc::new(Mutex::new(Vec::new()));
        let mut run = spawn_run(service, Arc::clone(&offered));

        queued.wait_for(|queued| *queued >= 2).await.expect("probe sender lives");
        cancel.cancel();
        let Some(mut service) = run_ends_without_more_input(&mut run).await else {
            panic!("run must end while the refresh waits for a decrypt permit");
        };

        assert!(offered.lock().is_empty(), "no key is offered after the cancel");
        assert!(service.known_pubkeys.is_empty(), "no key is marked known without a return");
        drop(held);
        let next = service.refresh().await;
        assert_eq!(pubkeys(&next), HashSet::from([pubkey_of(&sk_a), pubkey_of(&sk_b)]));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_cancel_ends_run_while_a_decrypt_runs_and_the_permit_stays_held() {
        let runtime_thread = std::thread::current().id();
        let (tx, mut arrived) = tokio::sync::watch::channel(0usize);
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let probe = Arc::new(ParkProbe { arrived: tx, gate: Arc::clone(&gate), runtime_thread });
        let limiter =
            DecryptLimiter::new(DEFAULT_DECRYPT_CONCURRENCY).with_probe(Arc::clone(&probe) as _);
        let observed = limiter.clone();
        let sk_a = SecretKey::generate();
        let sk_b = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "cancel-in-conversion".to_string(),
            keys: vec![make_raw_key_entry("a", &sk_a), make_raw_key_entry("b", &sk_b)],
            list_error: None,
        };
        let cancel = CancellationToken::new();
        let service = RefreshService::for_test(
            vec![Arc::new(provider)],
            HashSet::new(),
            Duration::from_millis(1),
            cancel.clone(),
        )
        .with_decrypt_limiter(limiter);
        let guard = RefreshGate { gate: Arc::clone(&gate) };
        let probe_handles = Arc::strong_count(&probe);
        let offered = Arc::new(Mutex::new(Vec::new()));
        let run = spawn_run(service, Arc::clone(&offered));

        tokio::time::timeout(
            Duration::from_secs(30),
            arrived.wait_for(|count| *count >= DEFAULT_DECRYPT_CONCURRENCY),
        )
        .await
        .expect("decrypt park hang guard")
        .expect("probe sender lives");
        cancel.cancel();
        let service = tokio::time::timeout(Duration::from_secs(30), run)
            .await
            .expect("run must end while a decrypt runs")
            .expect("run does not panic");

        // A reaped per-entry task drops its limiter clone. Each parked blocking
        // body keeps its own probe clone until the gate opens.
        let reaped = probe_handles + DEFAULT_DECRYPT_CONCURRENCY;
        tokio::time::timeout(Duration::from_secs(30), async {
            while Arc::strong_count(&probe) != reaped {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the aborted per-entry tasks are reaped");

        {
            let (lock, _) = &*gate;
            assert!(!*lock.lock().unwrap_or_else(|err| err.into_inner()), "the decrypts still run");
        }
        assert_eq!(
            observed.available_permits(),
            0,
            "each blocking body keeps its decrypt permit after the cancel"
        );
        assert!(offered.lock().is_empty());
        assert!(service.known_pubkeys.is_empty());

        drop(guard);
        tokio::time::timeout(Duration::from_secs(30), async {
            let mut held = Vec::with_capacity(DEFAULT_DECRYPT_CONCURRENCY);
            for _ in 0..DEFAULT_DECRYPT_CONCURRENCY {
                held.push(observed.acquire().await.expect("pool stays open"));
            }
        })
        .await
        .expect("permits return after the blocking bodies end");
    }

    /// A provider whose first `list_keys` never ends. Later listings are empty.
    struct ListParksOnce {
        first: AtomicBool,
        arrived: tokio::sync::watch::Sender<bool>,
    }

    #[async_trait]
    impl SecretProvider for ListParksOnce {
        fn name(&self) -> &str {
            "list-parks-once"
        }

        async fn list_keys(&self) -> Result<Vec<SecretKeyEntry>, SecretProviderError> {
            if self.first.swap(false, Ordering::SeqCst) {
                self.arrived.send_replace(true);
                std::future::pending::<()>().await;
            }
            Ok(Vec::new())
        }

        async fn fetch_key(&self, _id: &str) -> Result<KeyMaterial, SecretProviderError> {
            Err(SecretProviderError::Provider("nothing is listed".to_string()))
        }
    }

    /// Run `[earlier, ListParksOnce]`, cancel while the later provider lists
    /// its keys, and return the service that `run` returns.
    async fn cancel_during_the_later_provider(
        earlier: Arc<dyn SecretProvider>,
        deny: Option<DenylistCheck>,
    ) -> RefreshService {
        let (tx, mut arrived) = tokio::sync::watch::channel(false);
        let later = ListParksOnce { first: AtomicBool::new(true), arrived: tx };
        let cancel = CancellationToken::new();
        let service = RefreshService::with_denylist(
            vec![earlier, Arc::new(later)],
            HashSet::new(),
            deny,
            Duration::from_secs(1),
            cancel.clone(),
            SecretProviderMetrics::for_test(),
        );
        let offered = Arc::new(Mutex::new(Vec::new()));
        let mut run = spawn_run(service, Arc::clone(&offered));

        arrived.wait_for(|arrived| *arrived).await.expect("probe sender lives");
        cancel.cancel();
        let Some(service) = run_ends_without_more_input(&mut run).await else {
            panic!("run must end while a later provider lists its keys");
        };
        assert!(offered.lock().is_empty(), "no key is offered after the cancel");
        assert!(service.known_pubkeys.is_empty(), "a cancelled refresh marks no pubkey known");
        assert!(service.known_ids.is_empty(), "a cancelled refresh caches no id");
        service
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_cancel_in_a_later_provider_commits_nothing_and_the_next_refresh_fetches_again() {
        let sk = SecretKey::generate();
        let fetches = Arc::new(AtomicUsize::new(0));
        let earlier = counting_raw("earlier", "earlier-id", &sk, Arc::clone(&fetches));

        let mut service = cancel_during_the_later_provider(Arc::new(earlier), None).await;
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        let next = service.refresh().await;
        assert_eq!(pubkeys(&next), HashSet::from([pubkey_of(&sk)]), "the next refresh loads it");
        assert_eq!(fetches.load(Ordering::SeqCst), 2, "the next refresh fetches the id again");
        assert!(service.refresh().await.is_empty(), "a key is returned once");
        assert_eq!(fetches.load(Ordering::SeqCst), 2, "the committed id is cached");
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_key_denylisted_after_a_cancelled_refresh_is_not_returned() {
        let sk = SecretKey::generate();
        let pk = pubkey_of(&sk);
        let earlier = MockSecretProvider {
            name: "deny-after-cancel".to_string(),
            keys: vec![make_raw_key_entry("earlier-id", &sk)],
            list_error: None,
        };
        let denied = Arc::new(Mutex::new(HashSet::<[u8; 48]>::new()));
        let deny_set = Arc::clone(&denied);
        let deny: DenylistCheck =
            Arc::new(move |pubkey: &[u8; 48]| deny_set.lock().contains(pubkey));

        let mut service = cancel_during_the_later_provider(Arc::new(earlier), Some(deny)).await;
        denied.lock().insert(pk);

        assert!(service.refresh().await.is_empty(), "a denylisted key is not returned");
        assert!(!service.known_pubkeys.contains(&pk));
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_key_deleted_from_its_provider_after_a_cancelled_refresh_is_not_returned() {
        let sk = SecretKey::generate();
        let entries = Arc::new(Mutex::new(vec![ListedRaw {
            id: "earlier-id".to_string(),
            bytes: Zeroizing::new(sk.to_bytes()),
        }]));
        let earlier = MutableOpaqueList {
            entries: Arc::clone(&entries),
            fetches: Arc::new(AtomicUsize::new(0)),
            fetched_ids: Arc::new(Mutex::new(Vec::new())),
        };

        let mut service = cancel_during_the_later_provider(Arc::new(earlier), None).await;
        entries.lock().clear();

        assert!(service.refresh().await.is_empty(), "a deleted key is not returned");
        assert!(!service.known_pubkeys.contains(&pubkey_of(&sk)));
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_cancelled_refresh_does_not_count_its_keys_as_loaded() {
        const SOURCE: &str = "gauge-after-cancel";
        let sk = SecretKey::generate();
        let earlier = MockSecretProvider {
            name: SOURCE.to_string(),
            keys: vec![make_raw_key_entry("earlier-id", &sk)],
            list_error: None,
        };

        let mut service = cancel_during_the_later_provider(Arc::new(earlier), None).await;
        let gauge = service.metrics.keys_loaded.with_label_values(&[SOURCE]);
        assert_eq!(gauge.get(), 0.0, "a cancelled refresh adds nothing to KEYS_LOADED");

        gauge.set(3.0);
        assert_eq!(service.refresh().await.len(), 1);
        assert_eq!(gauge.get(), 4.0, "a refresh that ends adds its key");
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_cancel_during_the_offers_stops_them_and_forgets_the_rest() {
        let sk_a = SecretKey::generate();
        let sk_b = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "cancel-in-offers".to_string(),
            keys: vec![make_raw_key_entry("a", &sk_a), make_raw_key_entry("b", &sk_b)],
            list_error: None,
        };
        let cancel = CancellationToken::new();
        let service = RefreshService::for_test(
            vec![Arc::new(provider)],
            HashSet::new(),
            Duration::from_secs(1),
            cancel.clone(),
        );
        let offered = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&offered);
        let mut run = tokio::spawn(service.run(move |sk| {
            record.lock().push(pubkey_of(&sk));
            cancel.cancel();
            true
        }));

        let Some(service) = run_ends_without_more_input(&mut run).await else {
            panic!("run must end after the cancel in the first offer");
        };
        let offered = offered.lock().clone();
        assert_eq!(offered.len(), 1, "no key is offered after the cancel");
        assert_eq!(
            service.known_pubkeys,
            HashSet::from([offered[0]]),
            "a key that was not offered is not known"
        );
        assert_eq!(service.known_ids.len(), 1, "the id of a key that was not offered is forgotten");
    }

    // ── #1253: KEYS_LOADED counts a key that `on_new_key` admits ─────────

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_rejected_key_is_not_counted_as_loaded() {
        const SOURCE: &str = "gauge-rejected";
        let interval = Duration::from_secs(30);
        let sk = SecretKey::generate();
        let provider = MockSecretProvider {
            name: SOURCE.to_string(),
            keys: vec![make_raw_key_entry("rejected-id", &sk)],
            list_error: None,
        };
        let cancel = CancellationToken::new();
        let service = RefreshService::for_test(
            vec![Arc::new(provider)],
            HashSet::new(),
            interval,
            cancel.clone(),
        );
        let gauge = service.metrics.keys_loaded.with_label_values(&[SOURCE]);
        gauge.set(3.0);
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let run = tokio::spawn(service.run(move |got| {
            tx.try_send(pubkey_of(&got)).expect("offer channel accepts the key");
            false
        }));

        for cycle in 1..=2 {
            tokio::time::advance(interval).await;
            assert_eq!(offered_pubkey(&mut rx, interval).await, pubkey_of(&sk), "cycle {cycle}");
        }
        cancel.cancel();
        let service = run.await.expect("run returns after cancel");

        assert!(service.known_pubkeys.is_empty(), "a rejected key is not known");
        assert_eq!(gauge.get(), 3.0, "a key that on_new_key rejects adds nothing to KEYS_LOADED");
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_key_left_not_offered_after_a_cancel_is_not_counted_as_loaded() {
        const SOURCE: &str = "gauge-not-offered";
        let provider = MockSecretProvider {
            name: SOURCE.to_string(),
            keys: vec![
                make_raw_key_entry("a", &SecretKey::generate()),
                make_raw_key_entry("b", &SecretKey::generate()),
            ],
            list_error: None,
        };
        let cancel = CancellationToken::new();
        let service = RefreshService::for_test(
            vec![Arc::new(provider)],
            HashSet::new(),
            Duration::from_secs(1),
            cancel.clone(),
        );
        let gauge = service.metrics.keys_loaded.with_label_values(&[SOURCE]);
        gauge.set(3.0);
        let offers = Arc::new(AtomicUsize::new(0));
        let record = Arc::clone(&offers);
        let mut run = tokio::spawn(service.run(move |_| {
            record.fetch_add(1, Ordering::SeqCst);
            cancel.cancel();
            true
        }));

        let Some(service) = run_ends_without_more_input(&mut run).await else {
            panic!("run must end after the cancel in the first offer");
        };
        assert_eq!(offers.load(Ordering::SeqCst), 1, "no key is offered after the cancel");
        assert_eq!(service.known_pubkeys.len(), 1);
        assert_eq!(gauge.get(), 4.0, "only the admitted key adds to KEYS_LOADED");
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_key_admitted_after_a_rejection_is_counted_once() {
        const SOURCE: &str = "gauge-admitted-on-retry";
        let interval = Duration::from_secs(30);
        let sk = SecretKey::generate();
        let provider = MockSecretProvider {
            name: SOURCE.to_string(),
            keys: vec![make_raw_key_entry("retried-id", &sk)],
            list_error: None,
        };
        let cancel = CancellationToken::new();
        let service = RefreshService::for_test(
            vec![Arc::new(provider)],
            HashSet::new(),
            interval,
            cancel.clone(),
        );
        let gauge = service.metrics.keys_loaded.with_label_values(&[SOURCE]);
        gauge.set(3.0);
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let run = tokio::spawn(async move {
            let rejected_once = AtomicBool::new(false);
            service
                .run(move |got| {
                    tx.try_send(pubkey_of(&got)).expect("offer channel accepts the key");
                    rejected_once.swap(true, Ordering::SeqCst)
                })
                .await
        });

        for cycle in 1..=2 {
            tokio::time::advance(interval).await;
            assert_eq!(offered_pubkey(&mut rx, interval).await, pubkey_of(&sk), "cycle {cycle}");
        }
        cancel.cancel();
        let service = run.await.expect("run returns after cancel");

        assert!(service.known_pubkeys.contains(&pubkey_of(&sk)), "the second offer is kept");
        assert_eq!(gauge.get(), 4.0, "the key adds 1 to KEYS_LOADED when it is admitted");
    }

    #[tokio::test]
    async fn a_key_staged_by_an_earlier_provider_is_not_fetched_or_returned_again() {
        let sk = SecretKey::generate();
        let counted = |name: &str, entry, fetches: &Arc<AtomicUsize>| -> Arc<dyn SecretProvider> {
            Arc::new(CountingProvider {
                inner: MockSecretProvider {
                    name: name.to_string(),
                    keys: vec![entry],
                    list_error: None,
                },
                fetches: Arc::clone(fetches),
            })
        };
        let opaque_fetches = Arc::new(AtomicUsize::new(0));
        let listed_fetches = Arc::new(AtomicUsize::new(0));
        let again_fetches = Arc::new(AtomicUsize::new(0));
        let providers = vec![
            counted("opaque", make_raw_key_entry("k", &sk), &opaque_fetches),
            counted("listed", make_raw_key_entry_with_pubkey("k", &sk), &listed_fetches),
            counted("opaque-again", make_raw_key_entry("k", &sk), &again_fetches),
        ];
        let mut service = fresh_service(providers, HashSet::new(), None);

        let keys = service.refresh().await;

        assert_eq!(keys.len(), 1, "one key for one pubkey");
        assert_eq!(opaque_fetches.load(Ordering::SeqCst), 1);
        assert_eq!(
            listed_fetches.load(Ordering::SeqCst),
            0,
            "a listed staged pubkey is not fetched"
        );
        assert_eq!(again_fetches.load(Ordering::SeqCst), 1);
        assert_eq!(service.cached_pubkey(2, "k"), Some(pubkey_of(&sk)), "its id is still cached");
    }
}
