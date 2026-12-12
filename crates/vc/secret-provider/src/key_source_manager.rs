use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crypto::{KeyManager, Keypair, Keystore, KeystoreError, SecretKey};
use eth_types::canonical::pubkey_hex::parse_pubkey_hex;
use observability::logging::TruncatedPubkey;
use tokio::sync::OwnedSemaphorePermit;
use tracing::{info, info_span, warn, Instrument};

use crate::metrics::{classify_error, SecretProviderMetrics};
use crate::{
    KeyMaterial, LoadSummary, ProviderSummary, SecretKeyEntry, SecretProvider, SecretProviderError,
};

/// Default per-key fetch timeout shared by boot and refresh (historical refresh value).
pub const DEFAULT_KEY_FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Default max concurrent `fetch_key` calls per provider (JoinSet window).
///
/// Bounds provider thundering-herd risk on boot and especially on the lifetime
/// refresh loop (RF4-14 Finding 2 / F72 concurrency axis).
pub const DEFAULT_FETCH_CONCURRENCY: usize = 8;

/// At most this many keystore conversions run at once on one `DecryptLimiter`.
///
/// One scrypt decrypt can use up to [`crypto::MAX_KDF_WORKING_SET_BYTES`] (1 GiB),
/// so one limiter at this cap can hold 2 GiB. Boot and refresh each own a limiter.
/// A task acquires the permit on the async side and moves it into
/// `spawn_blocking`, so the cap still holds if that task is dropped while the
/// conversion runs.
pub const DEFAULT_DECRYPT_CONCURRENCY: usize = 2;

/// Test-only counters for the decrypt cap harness. Not a process-wide static.
#[cfg(test)]
pub(crate) trait DecryptProbe: Send + Sync {
    fn fetch_queued(&self, _delta: isize) {}
    fn queued(&self, _delta: isize) {}
    fn before_convert(&self) {}
    fn before_derive(&self) {}
}

/// A semaphore size in `1..=Semaphore::MAX_PERMITS`. `Semaphore::new` panics above that limit.
fn permit_count(requested: usize) -> usize {
    requested.clamp(1, tokio::sync::Semaphore::MAX_PERMITS)
}

/// Bounds concurrent secret-provider conversions (raw keys and keystore KDF).
///
/// [`Self::acquire`] waits on the async task. The owned permit moves into the
/// `spawn_blocking` closure and drops only when that body returns, including
/// unwind. A closed pool is [`SecretProviderError::Provider`], not a panic.
#[derive(Clone)]
pub(crate) struct DecryptLimiter {
    inner: Arc<tokio::sync::Semaphore>,
    #[cfg(test)]
    probe: Option<Arc<dyn DecryptProbe>>,
}

impl DecryptLimiter {
    /// Build a pool. `permits` below 1 is raised to 1 so a load cannot park forever,
    /// and `permits` above `Semaphore::MAX_PERMITS` is lowered to that limit.
    pub(crate) fn new(permits: usize) -> Self {
        Self {
            inner: Arc::new(tokio::sync::Semaphore::new(permit_count(permits))),
            #[cfg(test)]
            probe: None,
        }
    }

    /// Take one decrypt permit.
    ///
    /// A closed semaphore returns [`SecretProviderError::Provider`].
    pub(crate) async fn acquire(&self) -> Result<OwnedSemaphorePermit, SecretProviderError> {
        self.inner
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| SecretProviderError::Provider("decrypt limiter is closed".to_string()))
    }

    #[cfg(test)]
    pub(crate) fn with_probe(mut self, probe: Arc<dyn DecryptProbe>) -> Self {
        self.probe = Some(probe);
        self
    }

    /// Permits not currently held. The count is exact only when no acquire or
    /// release is in progress.
    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.inner.available_permits()
    }

    fn note_fetch_queued(&self, delta: isize) {
        #[cfg(test)]
        if let Some(probe) = &self.probe {
            probe.fetch_queued(delta);
        }
        #[cfg(not(test))]
        let _ = delta;
    }

    fn note_queued(&self, delta: isize) {
        #[cfg(test)]
        if let Some(probe) = &self.probe {
            probe.queued(delta);
        }
        #[cfg(not(test))]
        let _ = delta;
    }
}

/// How `fetch_provider_keys` updates `rvc_secret_provider_keys_loaded`.
///
/// Boot sets an absolute per-source total. Refresh must **not** overwrite that
/// gauge with a per-cycle delta (often 0 when all keys are already known), or
/// dashboards flip to zero on every idle refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeysLoadedUpdate {
    /// Set the gauge to this call's successfully loaded count (boot full load).
    SetAbsolute,
    /// Leave the gauge untouched in the pipeline. Callers that admit new keys
    /// (refresh) should [`common_metrics::Gauge::add`] only the newly admitted count.
    LeaveUnchanged,
}

/// Instrumented result of fetching keys from a single provider's listed entries.
///
/// Callers own post-processing: boot inserts into [`KeyManager`]; refresh returns new keys.
pub struct ProviderFetchResult {
    pub name: String,
    pub loaded: usize,
    pub skipped: usize,
    pub errors: Vec<String>,
    /// Successfully converted keys that passed the post-fetch denylist check.
    ///
    /// The `String` is the provider secret id. Callers that do not cache ids
    /// ignore it. The vec does not include denylisted or failed ids. Each pubkey
    /// was derived on the blocking pool, so callers do not derive it again.
    pub keys: Vec<(String, Keypair)>,
    /// Ids the post-fetch denylist check skipped, with the pubkey only.
    ///
    /// No [`SecretKey`], keystore JSON, or password is retained. List-time hex
    /// skips are not recorded here: those ids are never fetched.
    pub denied: Vec<(String, [u8; 48])>,
}

enum FetchOutcome {
    /// `convert_key_material` and the pubkey derivation finished on a blocking
    /// thread, or no decrypt permit was available for them.
    Converted(Result<Keypair, SecretProviderError>),
    Error(SecretProviderError),
    Timeout,
    /// `spawn_blocking` panicked or was cancelled. Same skip path as a `JoinSet` panic.
    TaskPanic(tokio::task::JoinError),
}

/// Denylist / skip predicate for the shared fetch pipeline (`Send + Sync` so the
/// future remains spawnable across boot and the refresh loop).
pub type SkipPubkey = Arc<dyn Fn(&[u8; 48]) -> bool + Send + Sync>;

/// Record a `list_keys` failure on the shared metric families (boot + refresh).
pub fn record_list_keys_failure(
    metrics: &SecretProviderMetrics,
    provider_name: &str,
    err: &SecretProviderError,
    started: Instant,
) {
    metrics.errors.with_label_values(&[provider_name, classify_error(err)]).inc();
    metrics
        .load_duration
        .with_label_values(&[provider_name])
        .observe(started.elapsed().as_secs_f64());
}

/// Shared instrumented fetch pipeline for boot and refresh (RF4-14 / E9).
///
/// Owns: hex denylist precheck, bounded concurrent `JoinSet` fan-out, per-fetch
/// `tokio::time::timeout`, `secret_provider.fetch_key` spans, error + duration
/// metrics, and optional absolute `KEYS_LOADED` gauge update.
///
/// `is_denied` is consulted both before fetch (when `pubkey_hex` is present) and
/// after conversion (fail-closed when list metadata omits the pubkey).
/// `load_started` is used for the duration histogram (callers may start it before
/// `list_keys` so list latency is included).
/// `concurrency` caps in-flight `fetch_key` tasks (minimum 1).
/// `decrypt_limiter` caps conversions. The fetch permit is dropped before that
/// wait, and `convert_key_material` and the pubkey derivation run inside
/// `spawn_blocking`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fetch_provider_keys(
    provider: Arc<dyn SecretProvider>,
    entries: &[SecretKeyEntry],
    is_denied: Option<SkipPubkey>,
    timeout: Duration,
    concurrency: usize,
    load_started: Instant,
    keys_loaded_update: KeysLoadedUpdate,
    decrypt_limiter: &DecryptLimiter,
    metrics: &SecretProviderMetrics,
) -> ProviderFetchResult {
    let provider_name = provider.name().to_string();
    let mut loaded = 0usize;
    let mut skipped = 0usize;
    let mut errors = Vec::new();
    let mut keys = Vec::new();
    let mut denied = Vec::new();

    let semaphore = Arc::new(tokio::sync::Semaphore::new(permit_count(concurrency)));
    let mut join_set = tokio::task::JoinSet::new();
    for entry in entries {
        // Early skip when list_keys already provides the pubkey.
        if let (Some(ref deny), Some(ref hex_str)) = (&is_denied, &entry.pubkey_hex) {
            if let Ok(pk) = parse_pubkey_hex(hex_str) {
                let arr = *pk.as_bytes();
                if deny(&arr) {
                    let pubkey_hex = format!("0x{}", hex::encode(arr));
                    info!(
                        pubkey = %TruncatedPubkey::new(&pubkey_hex),
                        source = %provider_name,
                        "Skipping denylisted secret-provider key"
                    );
                    skipped += 1;
                    continue;
                }
            }
        }

        let id = entry.id.clone();
        let prov = Arc::clone(&provider);
        let prov_name = provider_name.clone();
        let permit = Arc::clone(&semaphore);
        let limiter = decrypt_limiter.clone();
        let fetch_span = info_span!(
            "secret_provider.fetch_key",
            key.id = %id,
            provider.name = %prov_name,
        );
        join_set.spawn(
            async move {
                // Bound in-flight fetches; acquire before the timed fetch so the
                // timeout does not count queue wait against the provider SLA.
                limiter.note_fetch_queued(1);
                let fetch_permit = permit
                    .acquire_owned()
                    .await
                    .expect("fetch concurrency semaphore is never closed");
                limiter.note_fetch_queued(-1);
                let fetched = tokio::time::timeout(timeout, prov.fetch_key(&id)).await;
                // Drop the fetch permit before the decrypt wait. A task never
                // holds a fetch permit and a decrypt permit together.
                drop(fetch_permit);
                let outcome = match fetched {
                    Ok(Ok(material)) => convert_with_decrypt_permit(&limiter, &id, material).await,
                    Ok(Err(e)) => FetchOutcome::Error(e),
                    Err(_elapsed) => FetchOutcome::Timeout,
                };
                (id, outcome)
            }
            .instrument(fetch_span),
        );
    }

    let listed_pubkeys: HashMap<&str, [u8; 48]> = entries
        .iter()
        .filter_map(|entry| {
            let pubkey = parse_pubkey_hex(entry.pubkey_hex.as_deref()?).ok()?;
            Some((entry.id.as_str(), *pubkey.as_bytes()))
        })
        .collect();

    while let Some(join_result) = join_set.join_next().await {
        let (entry_id, outcome) = match join_result {
            Ok(pair) => pair,
            Err(err) => {
                record_task_failure(metrics, &provider_name, &err, &mut skipped, &mut errors);
                continue;
            }
        };

        match outcome {
            FetchOutcome::Converted(Ok(keypair)) => {
                let pubkey_bytes = keypair.pubkey_bytes();
                if listed_pubkeys.get(entry_id.as_str()).is_some_and(|pk| *pk != pubkey_bytes) {
                    warn!(
                        key_id = %entry_id,
                        source = %provider_name,
                        "The secret id names a different pubkey than its key; correct the id"
                    );
                }
                if is_denied.as_ref().is_some_and(|deny| deny(&pubkey_bytes)) {
                    let pubkey_hex = format!("0x{}", hex::encode(pubkey_bytes));
                    info!(
                        pubkey = %TruncatedPubkey::new(&pubkey_hex),
                        source = %provider_name,
                        "Skipping denylisted secret-provider key"
                    );
                    skipped += 1;
                    // Pubkey only. `keypair` drops here and zeroizes.
                    denied.push((entry_id, pubkey_bytes));
                    continue;
                }
                loaded += 1;
                keys.push((entry_id, keypair));
            }
            FetchOutcome::Converted(Err(e)) => {
                warn!(
                    key_id = %entry_id,
                    source = %provider_name,
                    error = %e,
                    "Key fetch failure"
                );
                metrics
                    .errors
                    .with_label_values(&[provider_name.as_str(), classify_error(&e)])
                    .inc();
                skipped += 1;
                errors.push(format!("{}: {}", entry_id, e));
            }
            FetchOutcome::TaskPanic(err) => {
                record_task_failure(metrics, &provider_name, &err, &mut skipped, &mut errors);
            }
            FetchOutcome::Error(e) => {
                tracing::Span::current().in_scope(|| {
                    tracing::error!(
                        provider = %provider_name,
                        key_id = %entry_id,
                        error = %e,
                        "Failed to fetch key"
                    );
                });
                metrics
                    .errors
                    .with_label_values(&[provider_name.as_str(), classify_error(&e)])
                    .inc();
                skipped += 1;
                errors.push(format!("{}: {}", entry_id, e));
            }
            FetchOutcome::Timeout => {
                warn!(
                    provider = %provider_name,
                    key_id = %entry_id,
                    timeout_secs = timeout.as_secs(),
                    "Timed out fetching key from secret provider"
                );
                metrics.errors.with_label_values(&[provider_name.as_str(), "timeout"]).inc();
                skipped += 1;
                errors.push(format!("{}: fetch timed out after {}s", entry_id, timeout.as_secs()));
            }
        }
    }

    match keys_loaded_update {
        KeysLoadedUpdate::SetAbsolute => {
            metrics.keys_loaded.with_label_values(&[provider_name.as_str()]).set(loaded as f64);
        }
        KeysLoadedUpdate::LeaveUnchanged => {}
    }
    metrics
        .load_duration
        .with_label_values(&[provider_name.as_str()])
        .observe(load_started.elapsed().as_secs_f64());

    ProviderFetchResult { name: provider_name, loaded, skipped, errors, keys, denied }
}

/// Skip the key of a task that panicked or was cancelled. The key is counted
/// and never loaded.
///
/// The log and `errors` get the kind and the task id. The text of `err` can
/// contain the panic payload, thus it is not used.
fn record_task_failure(
    metrics: &SecretProviderMetrics,
    provider_name: &str,
    err: &tokio::task::JoinError,
    skipped: &mut usize,
    errors: &mut Vec<String>,
) {
    let (kind, error_type) = if err.is_cancelled() {
        ("cancelled", "task_cancelled")
    } else {
        ("panicked", "task_panic")
    };
    let task_id = err.id();
    warn!(
        provider = %provider_name,
        task_id = %task_id,
        kind,
        "Secret-provider task did not finish, skipping"
    );
    metrics.errors.with_label_values(&[provider_name, error_type]).inc();
    *skipped += 1;
    errors.push(format!("task {task_id} {kind}"));
}

/// Acquire a decrypt permit, then run [`convert_key_material`] and derive the
/// pubkey on the blocking pool.
///
/// The permit is moved into the closure (`let _permit = permit`) and drops when
/// the body returns or unwinds. The fetch permit is already gone. The closure
/// runs under the caller's tracing dispatcher and enters the current
/// `secret_provider.fetch_key` span; its fields stay `key.id` and `provider.name`.
/// A closed pool is a conversion error, not a fetch error.
async fn convert_with_decrypt_permit(
    limiter: &DecryptLimiter,
    id: &str,
    material: KeyMaterial,
) -> FetchOutcome {
    limiter.note_queued(1);
    let permit = match limiter.acquire().await {
        Ok(permit) => permit,
        Err(err) => {
            limiter.note_queued(-1);
            return FetchOutcome::Converted(Err(err));
        }
    };
    limiter.note_queued(-1);

    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let span = tracing::Span::current();
    let id = id.to_owned();
    #[cfg(test)]
    let probe = limiter.probe.clone();
    let joined = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        tracing::dispatcher::with_default(&dispatch, || {
            let _entered = span.enter();
            #[cfg(test)]
            if let Some(probe) = probe.as_ref() {
                probe.before_convert();
            }
            let converted = convert_key_material(&id, material);
            #[cfg(test)]
            if let (Ok(_), Some(probe)) = (&converted, probe.as_ref()) {
                probe.before_derive();
            }
            converted.map(Keypair::from_secret_key)
        })
    })
    .await;

    match joined {
        Ok(result) => FetchOutcome::Converted(result),
        Err(err) => FetchOutcome::TaskPanic(err),
    }
}

pub struct KeySourceManager {
    providers: Vec<Arc<dyn SecretProvider>>,
    /// When true, any provider `list_keys` failure aborts the load (SEC-9 / M-9).
    /// Default is resilient: log and continue so healthy providers still load.
    strict: bool,
    /// Per-key fetch timeout (default [`DEFAULT_KEY_FETCH_TIMEOUT`]).
    fetch_timeout: Duration,
    /// Max concurrent `fetch_key` tasks per provider (default [`DEFAULT_FETCH_CONCURRENCY`]).
    fetch_concurrency: usize,
    /// Conversions for this manager. Not shared with [`crate::RefreshService`].
    decrypt_limiter: DecryptLimiter,
    metrics: SecretProviderMetrics,
}

impl KeySourceManager {
    /// Reports on the families of `metrics`.
    pub fn new(providers: Vec<Box<dyn SecretProvider>>, metrics: SecretProviderMetrics) -> Self {
        Self::from_arc(providers.into_iter().map(Arc::from).collect(), metrics)
    }

    /// [`Self::new`] for providers that the caller shares.
    pub fn from_arc(
        providers: Vec<Arc<dyn SecretProvider>>,
        metrics: SecretProviderMetrics,
    ) -> Self {
        Self {
            providers,
            strict: false,
            fetch_timeout: DEFAULT_KEY_FETCH_TIMEOUT,
            fetch_concurrency: DEFAULT_FETCH_CONCURRENCY,
            decrypt_limiter: DecryptLimiter::new(DEFAULT_DECRYPT_CONCURRENCY),
            metrics,
        }
    }

    /// [`Self::new`] on a registry of its own, for a test that reads no served metric.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn for_test(providers: Vec<Box<dyn SecretProvider>>) -> Self {
        Self::new(providers, SecretProviderMetrics::for_test())
    }

    /// Fail-fast when any provider's `list_keys` fails (SEC-9 / M-9 strict mode).
    pub fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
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

    /// Replace this manager's decrypt pool. `permits` below 1 is raised to 1, and
    /// `permits` above `Semaphore::MAX_PERMITS` is lowered to that limit.
    #[cfg(test)]
    pub(crate) fn with_decrypt_concurrency(mut self, permits: usize) -> Self {
        self.decrypt_limiter = DecryptLimiter::new(permits);
        self
    }

    /// Install a per-limiter probe. The probe is not a process-wide static.
    #[cfg(test)]
    pub(crate) fn with_decrypt_probe(mut self, probe: Arc<dyn DecryptProbe>) -> Self {
        self.decrypt_limiter.probe = Some(probe);
        self
    }

    /// Load every provider key into `key_manager` (no denylist).
    pub async fn load_all(
        &self,
        key_manager: &mut KeyManager,
    ) -> Result<LoadSummary, SecretProviderError> {
        self.load_all_except(key_manager, None).await
    }

    /// Load provider keys, skipping any pubkey present in `denylist` (SEC-1b).
    ///
    /// Denylisted keys are counted as `skipped` and never inserted, so a key
    /// deleted via the Keymanager API cannot resurrect from GCP/etc. on boot.
    ///
    /// Provider resilience (SEC-9 / M-9): by default a single provider's
    /// `list_keys` failure is logged and skipped so other providers can still
    /// contribute keys. Enable [`Self::with_strict`] to restore fail-fast.
    /// If every configured provider fails `list_keys`, the load still returns
    /// `Err` (all sources failing remains fatal).
    #[tracing::instrument(
        name = "secret_provider.load_all",
        skip_all,
        fields(providers.count = self.providers.len())
    )]
    pub async fn load_all_except(
        &self,
        key_manager: &mut KeyManager,
        denylist: Option<&HashSet<[u8; 48]>>,
    ) -> Result<LoadSummary, SecretProviderError> {
        let mut summary = LoadSummary::default();
        let mut list_successes = 0usize;
        let mut last_list_error: Option<SecretProviderError> = None;

        // Build SkipPubkey once for all providers (avoid cloning HashSet per provider).
        let is_denied: Option<SkipPubkey> = denylist.map(|set| {
            let set = Arc::new(set.clone());
            Arc::new(move |pk: &[u8; 48]| set.contains(pk)) as SkipPubkey
        });

        for provider in &self.providers {
            let provider_name = provider.name().to_string();
            let timer = Instant::now();

            let list_span = info_span!(
                "secret_provider.list_keys",
                provider.name = %provider_name,
                keys.count = tracing::field::Empty,
            );
            let entries = match provider.list_keys().instrument(list_span.clone()).await {
                Ok(entries) => {
                    list_successes += 1;
                    entries
                }
                Err(err) => {
                    record_list_keys_failure(&self.metrics, &provider_name, &err, timer);
                    if self.strict {
                        return Err(err);
                    }
                    tracing::error!(
                        provider = %provider_name,
                        error = %err,
                        "Failed to list keys from secret provider; continuing with remaining providers"
                    );
                    summary.per_provider.push(ProviderSummary {
                        name: provider_name,
                        loaded: 0,
                        skipped: 0,
                        errors: vec![err.to_string()],
                    });
                    last_list_error = Some(err);
                    continue;
                }
            };
            list_span.record("keys.count", entries.len());
            if entries.is_empty() {
                warn!(
                    provider = %provider_name,
                    "The secret provider lists no key; check its project and prefix"
                );
            }

            let fetch = fetch_provider_keys(
                Arc::clone(provider),
                &entries,
                is_denied.clone(),
                self.fetch_timeout,
                self.fetch_concurrency,
                timer,
                KeysLoadedUpdate::SetAbsolute,
                &self.decrypt_limiter,
                &self.metrics,
            )
            .await;

            for (_id, keypair) in fetch.keys {
                let pubkey_hex = format!("0x{}", hex::encode(keypair.pubkey_bytes()));
                info!(
                    pubkey = %TruncatedPubkey::new(&pubkey_hex),
                    source = %provider_name,
                    "New key discovered"
                );
                key_manager.insert_keypair(keypair);
            }

            summary.per_provider.push(ProviderSummary {
                name: fetch.name,
                loaded: fetch.loaded,
                skipped: fetch.skipped,
                errors: fetch.errors,
            });
        }

        // All configured providers failed list_keys — still fatal (SEC-9 / M-9).
        if list_successes == 0 {
            if let Some(err) = last_list_error {
                return Err(err);
            }
        }

        Ok(summary)
    }
}

pub fn convert_key_material(
    id: &str,
    material: KeyMaterial,
) -> Result<SecretKey, SecretProviderError> {
    match material {
        KeyMaterial::RawKey(bytes) => SecretKey::from_bytes(&bytes[..]).map_err(|e| {
            SecretProviderError::InvalidKeyMaterial(format!("invalid raw key for {}: {}", id, e))
        }),
        KeyMaterial::Keystore { keystore_json, password } => {
            let keystore = Keystore::from_json(&keystore_json).map_err(|e| {
                SecretProviderError::DecryptionFailed {
                    id: id.to_string(),
                    reason: format!("invalid keystore JSON: {}", keystore_error_reason(&e)),
                }
            })?;
            keystore.decrypt(password.as_bytes()).map_err(|e| {
                SecretProviderError::DecryptionFailed {
                    id: id.to_string(),
                    reason: format!("decryption failed: {}", keystore_error_reason(&e)),
                }
            })
        }
    }
}

/// The text of a keystore error without a name or a value of the document.
///
/// The match has no wildcard, so a new [`KeystoreError`] variant must be examined here.
fn keystore_error_reason(err: &KeystoreError) -> String {
    match err {
        KeystoreError::UnsupportedKdf(_) => "unsupported KDF function".to_string(),
        KeystoreError::UnsupportedCipher(_) => "unsupported cipher function".to_string(),
        KeystoreError::UnsupportedChecksum(_) => "unsupported checksum function".to_string(),
        KeystoreError::InvalidHex(_) => "invalid hex encoding".to_string(),
        KeystoreError::KeyDerivationFailed(_) => "key derivation failed".to_string(),
        KeystoreError::DecryptionFailed(_) => "decryption failed".to_string(),
        KeystoreError::RateLimitExceeded(_) => "rate limit exceeded".to_string(),
        KeystoreError::Io(_) => "read error".to_string(),
        // Fixed text, numbers, or (for InvalidJson) the kind and the position only.
        KeystoreError::InvalidJson(_)
        | KeystoreError::UnsupportedVersion(_)
        | KeystoreError::ChecksumMismatch
        | KeystoreError::InvalidScryptParams(_)
        | KeystoreError::InvalidPbkdf2Params(_)
        | KeystoreError::InvalidIvLength { .. }
        | KeystoreError::InvalidSecretKey(_)
        | KeystoreError::InvalidPassword(_) => err.to_string(),
    }
}

#[cfg(any(test, feature = "test-utils"))]
pub mod mock {
    use async_trait::async_trait;

    use crate::{KeyMaterial, SecretKeyEntry, SecretProvider, SecretProviderError};

    pub struct MockSecretProvider {
        pub name: String,
        pub keys: Vec<(SecretKeyEntry, Result<KeyMaterial, SecretProviderError>)>,
        pub list_error: Option<SecretProviderError>,
    }

    impl MockSecretProvider {
        fn clone_error(err: &SecretProviderError) -> SecretProviderError {
            match err {
                SecretProviderError::Auth(msg) => SecretProviderError::Auth(msg.clone()),
                SecretProviderError::NotFound(msg) => SecretProviderError::NotFound(msg.clone()),
                SecretProviderError::Provider(msg) => SecretProviderError::Provider(msg.clone()),
                SecretProviderError::InvalidKeyMaterial(msg) => {
                    SecretProviderError::InvalidKeyMaterial(msg.clone())
                }
                SecretProviderError::DecryptionFailed { id, reason } => {
                    SecretProviderError::DecryptionFailed { id: id.clone(), reason: reason.clone() }
                }
            }
        }

        fn clone_material(material: &KeyMaterial) -> KeyMaterial {
            match material {
                KeyMaterial::RawKey(bytes) => KeyMaterial::RawKey(bytes.clone()),
                KeyMaterial::Keystore { keystore_json, password } => KeyMaterial::Keystore {
                    keystore_json: keystore_json.clone(),
                    password: password.clone(),
                },
            }
        }
    }

    #[async_trait]
    impl SecretProvider for MockSecretProvider {
        fn name(&self) -> &str {
            &self.name
        }

        async fn list_keys(&self) -> Result<Vec<SecretKeyEntry>, SecretProviderError> {
            if let Some(ref err) = self.list_error {
                return Err(Self::clone_error(err));
            }
            Ok(self
                .keys
                .iter()
                .map(|(entry, _)| SecretKeyEntry {
                    id: entry.id.clone(),
                    pubkey_hex: entry.pubkey_hex.clone(),
                })
                .collect())
        }

        async fn fetch_key(&self, id: &str) -> Result<KeyMaterial, SecretProviderError> {
            for (entry, result) in &self.keys {
                if entry.id == id {
                    return match result {
                        Ok(material) => Ok(Self::clone_material(material)),
                        Err(e) => Err(Self::clone_error(e)),
                    };
                }
            }
            Err(SecretProviderError::NotFound(format!("key {} not found in mock", id)))
        }
    }

    /// An EIP-2335 keystore of `sk` with cheap scrypt (n = 2), for tests that run a real KDF.
    #[cfg(test)]
    pub(crate) fn cheap_scrypt_keystore(sk: &crypto::SecretKey, password: &str) -> KeyMaterial {
        let kdf = crypto::EncryptionKdf::ScryptWith { n: 2, r: 1, p: 1, dklen: 32 };
        let keystore =
            crypto::Keystore::encrypt(sk, password.as_bytes(), "", kdf).expect("encrypt keystore");
        KeyMaterial::Keystore {
            keystore_json: zeroize::Zeroizing::new(keystore.to_json().expect("keystore json")),
            password: zeroize::Zeroizing::new(password.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)] // Gate 1: tests round-trip raw key bytes for assertions; not a logging surface
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Condvar, Mutex as StdMutex};
    use std::thread::ThreadId;
    use std::time::{Duration, Instant};

    use parking_lot::Mutex;

    use crypto::SecretKey;
    use tracing_subscriber::layer::SubscriberExt;
    use zeroize::Zeroizing;

    use super::*;
    use crate::key_source_manager::mock::MockSecretProvider;
    use crate::{SecretKeyEntry, SecretProviderError};

    struct SpanCapture {
        spans: Arc<Mutex<Vec<String>>>,
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for SpanCapture {
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            _id: &tracing::span::Id,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            self.spans.lock().push(attrs.metadata().name().to_string());
        }
    }

    struct FieldCapture {
        fields: Arc<Mutex<Vec<(String, String, String)>>>,
    }

    impl<S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>>
        tracing_subscriber::Layer<S> for FieldCapture
    {
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            _id: &tracing::span::Id,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let span_name = attrs.metadata().name().to_string();
            let mut visitor = FieldVisitor(self.fields.clone(), span_name);
            attrs.record(&mut visitor);
        }

        fn on_record(
            &self,
            id: &tracing::span::Id,
            values: &tracing::span::Record<'_>,
            ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let span_name = ctx.span(id).map(|s| s.name().to_string()).unwrap_or_default();
            let mut visitor = FieldVisitor(self.fields.clone(), span_name);
            values.record(&mut visitor);
        }
    }

    struct FieldVisitor(Arc<Mutex<Vec<(String, String, String)>>>, String);

    impl tracing::field::Visit for FieldVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.lock().push((self.1.clone(), field.name().to_string(), format!("{:?}", value)));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.lock().push((self.1.clone(), field.name().to_string(), value.to_string()));
        }

        fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
            self.0.lock().push((self.1.clone(), field.name().to_string(), value.to_string()));
        }
    }

    fn make_raw_key_entry(
        id: &str,
        sk: &SecretKey,
    ) -> (SecretKeyEntry, Result<KeyMaterial, SecretProviderError>) {
        let bytes: [u8; 32] = sk.to_bytes();
        (SecretKeyEntry { id: id.to_string(), pubkey_hex: None }, Ok(KeyMaterial::raw_key(&bytes)))
    }

    #[tokio::test]
    async fn test_multi_provider_aggregation() {
        let sk1 = SecretKey::generate();
        let sk2 = SecretKey::generate();

        let provider1 = MockSecretProvider {
            name: "provider-a".to_string(),
            keys: vec![make_raw_key_entry("key-1", &sk1)],
            list_error: None,
        };
        let provider2 = MockSecretProvider {
            name: "provider-b".to_string(),
            keys: vec![make_raw_key_entry("key-2", &sk2)],
            list_error: None,
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(provider1), Box::new(provider2)]);
        let mut km = KeyManager::new();
        let summary = ksm.load_all(&mut km).await.expect("should succeed");

        assert_eq!(summary.per_provider.len(), 2);
        assert_eq!(summary.per_provider[0].loaded, 1);
        assert_eq!(summary.per_provider[1].loaded, 1);
        assert_eq!(km.len(), 2);
    }

    #[tokio::test]
    async fn test_partial_failure_skip() {
        let sk1 = SecretKey::generate();

        let provider = MockSecretProvider {
            name: "mixed".to_string(),
            keys: vec![
                make_raw_key_entry("good-key", &sk1),
                (
                    SecretKeyEntry { id: "bad-key".to_string(), pubkey_hex: None },
                    Err(SecretProviderError::Provider("network error".into())),
                ),
            ],
            list_error: None,
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();
        let summary = ksm.load_all(&mut km).await.expect("should succeed");

        assert_eq!(summary.per_provider[0].loaded, 1);
        assert_eq!(summary.per_provider[0].skipped, 1);
        assert_eq!(km.len(), 1);
    }

    #[tokio::test]
    async fn test_empty_provider() {
        let provider =
            MockSecretProvider { name: "empty".to_string(), keys: vec![], list_error: None };

        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();
        let summary = ksm.load_all(&mut km).await.expect("should succeed");

        assert_eq!(summary.per_provider.len(), 1);
        assert_eq!(summary.per_provider[0].loaded, 0);
        assert_eq!(summary.per_provider[0].skipped, 0);
        assert!(km.is_empty());
    }

    #[tokio::test]
    async fn test_auth_error_propagation() {
        // A single provider that fails list_keys is "all sources failing" → still fatal.
        let provider = MockSecretProvider {
            name: "auth-fail".to_string(),
            keys: vec![],
            list_error: Some(SecretProviderError::Auth("forbidden".into())),
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();
        let result = ksm.load_all(&mut km).await;

        assert!(matches!(result, Err(SecretProviderError::Auth(_))));
    }

    // ── SEC-9 / M-9: provider resilience ──────────────────────────────────

    #[tokio::test]
    async fn test_one_failing_provider_starts_with_healthy_keys() {
        let sk = SecretKey::generate();
        let healthy = MockSecretProvider {
            name: "healthy".to_string(),
            keys: vec![make_raw_key_entry("good-key", &sk)],
            list_error: None,
        };
        let failing = MockSecretProvider {
            name: "failing".to_string(),
            keys: vec![],
            list_error: Some(SecretProviderError::Provider("network down".into())),
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(failing), Box::new(healthy)]);
        let mut km = KeyManager::new();
        let summary = ksm.load_all(&mut km).await.expect("healthy provider should save the load");

        assert_eq!(km.len(), 1, "healthy provider's key must load");
        assert_eq!(summary.per_provider.len(), 2);
        let failing_summary =
            summary.per_provider.iter().find(|p| p.name == "failing").expect("failing summary");
        assert_eq!(failing_summary.loaded, 0);
        assert!(!failing_summary.errors.is_empty());
        let healthy_summary =
            summary.per_provider.iter().find(|p| p.name == "healthy").expect("healthy summary");
        assert_eq!(healthy_summary.loaded, 1);
    }

    #[tokio::test]
    async fn test_strict_mode_aborts_on_provider_failure() {
        let sk = SecretKey::generate();
        let healthy = MockSecretProvider {
            name: "healthy".to_string(),
            keys: vec![make_raw_key_entry("good-key", &sk)],
            list_error: None,
        };
        let failing = MockSecretProvider {
            name: "failing".to_string(),
            keys: vec![],
            list_error: Some(SecretProviderError::Provider("network down".into())),
        };

        // Failing provider first so strict mode aborts before healthy is reached.
        let ksm = KeySourceManager::for_test(vec![Box::new(failing), Box::new(healthy)])
            .with_strict(true);
        let mut km = KeyManager::new();
        let result = ksm.load_all(&mut km).await;

        assert!(matches!(result, Err(SecretProviderError::Provider(_))));
        assert!(km.is_empty(), "strict mode must not partially load after a failure");
    }

    #[tokio::test]
    async fn test_all_sources_failing_aborts() {
        let a = MockSecretProvider {
            name: "a".to_string(),
            keys: vec![],
            list_error: Some(SecretProviderError::Auth("a forbidden".into())),
        };
        let b = MockSecretProvider {
            name: "b".to_string(),
            keys: vec![],
            list_error: Some(SecretProviderError::Provider("b down".into())),
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(a), Box::new(b)]);
        let mut km = KeyManager::new();
        let result = ksm.load_all(&mut km).await;

        assert!(result.is_err(), "all providers failing must be fatal");
        assert!(km.is_empty());
    }

    #[tokio::test]
    async fn test_summary_correctness() {
        let sk1 = SecretKey::generate();
        let sk2 = SecretKey::generate();

        let provider = MockSecretProvider {
            name: "summary-test".to_string(),
            keys: vec![
                make_raw_key_entry("ok-1", &sk1),
                make_raw_key_entry("ok-2", &sk2),
                (
                    SecretKeyEntry { id: "fail-1".to_string(), pubkey_hex: None },
                    Err(SecretProviderError::InvalidKeyMaterial("bad".into())),
                ),
            ],
            list_error: None,
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();
        let summary = ksm.load_all(&mut km).await.expect("should succeed");

        let ps = &summary.per_provider[0];
        assert_eq!(ps.loaded, 2);
        assert_eq!(ps.skipped, 1);
        assert_eq!(ps.loaded + ps.skipped, 3);
        assert_eq!(ps.errors.len(), 1);
    }

    #[tokio::test]
    async fn test_load_all_creates_span() {
        let sk = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "test-prov".to_string(),
            keys: vec![make_raw_key_entry("k1", &sk)],
            list_error: None,
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();

        let spans = Arc::new(Mutex::new(Vec::new()));
        let layer = SpanCapture { spans: spans.clone() };
        let subscriber = tracing_subscriber::registry().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        ksm.load_all(&mut km).await.unwrap();

        let captured = spans.lock();
        assert!(
            captured.contains(&"secret_provider.load_all".to_string()),
            "Expected secret_provider.load_all span, got: {:?}",
            *captured
        );
    }

    #[tokio::test]
    async fn test_load_all_creates_list_keys_span() {
        let sk = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "test-prov".to_string(),
            keys: vec![make_raw_key_entry("k1", &sk)],
            list_error: None,
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();

        let spans = Arc::new(Mutex::new(Vec::new()));
        let layer = SpanCapture { spans: spans.clone() };
        let subscriber = tracing_subscriber::registry().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        ksm.load_all(&mut km).await.unwrap();

        let captured = spans.lock();
        assert!(
            captured.contains(&"secret_provider.list_keys".to_string()),
            "Expected secret_provider.list_keys span, got: {:?}",
            *captured
        );
    }

    #[tokio::test]
    async fn test_load_all_creates_fetch_key_span() {
        let sk = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "test-prov".to_string(),
            keys: vec![make_raw_key_entry("k1", &sk)],
            list_error: None,
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();

        let spans = Arc::new(Mutex::new(Vec::new()));
        let layer = SpanCapture { spans: spans.clone() };
        let subscriber = tracing_subscriber::registry().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        ksm.load_all(&mut km).await.unwrap();

        let captured = spans.lock();
        assert!(
            captured.contains(&"secret_provider.fetch_key".to_string()),
            "Expected secret_provider.fetch_key span, got: {:?}",
            *captured
        );
    }

    #[tokio::test]
    async fn test_load_all_span_records_providers_count() {
        let sk1 = SecretKey::generate();
        let sk2 = SecretKey::generate();
        let p1 = MockSecretProvider {
            name: "prov-a".to_string(),
            keys: vec![make_raw_key_entry("k1", &sk1)],
            list_error: None,
        };
        let p2 = MockSecretProvider {
            name: "prov-b".to_string(),
            keys: vec![make_raw_key_entry("k2", &sk2)],
            list_error: None,
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(p1), Box::new(p2)]);
        let mut km = KeyManager::new();

        let fields = Arc::new(Mutex::new(Vec::new()));
        let layer = FieldCapture { fields: fields.clone() };
        let subscriber = tracing_subscriber::registry().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        ksm.load_all(&mut km).await.unwrap();

        let captured = fields.lock();
        assert!(
            captured.iter().any(|(span, field, value)| span == "secret_provider.load_all"
                && field == "providers.count"
                && value == "2"),
            "Expected providers.count=2 on load_all span, got: {:?}",
            *captured
        );
    }

    #[tokio::test]
    async fn test_list_keys_span_records_keys_count() {
        let sk = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "test-prov".to_string(),
            keys: vec![
                make_raw_key_entry("k1", &sk),
                make_raw_key_entry("k2", &SecretKey::generate()),
            ],
            list_error: None,
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();

        let fields = Arc::new(Mutex::new(Vec::new()));
        let layer = FieldCapture { fields: fields.clone() };
        let subscriber = tracing_subscriber::registry().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        ksm.load_all(&mut km).await.unwrap();

        let captured = fields.lock();
        assert!(
            captured.iter().any(|(span, field, value)| span == "secret_provider.list_keys"
                && field == "keys.count"
                && value == "2"),
            "Expected keys.count=2 on list_keys span, got: {:?}",
            *captured
        );
    }

    #[tokio::test]
    async fn test_fetch_key_span_records_key_id() {
        let sk = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "test-prov".to_string(),
            keys: vec![make_raw_key_entry("my-key-id", &sk)],
            list_error: None,
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();

        let fields = Arc::new(Mutex::new(Vec::new()));
        let layer = FieldCapture { fields: fields.clone() };
        let subscriber = tracing_subscriber::registry().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        ksm.load_all(&mut km).await.unwrap();

        let captured = fields.lock();
        assert!(
            captured.iter().any(|(span, field, value)| span == "secret_provider.fetch_key"
                && field == "key.id"
                && value == "my-key-id"),
            "Expected key.id=my-key-id on fetch_key span, got: {:?}",
            *captured
        );
    }

    #[tokio::test]
    async fn test_list_keys_span_records_provider_name() {
        let sk = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "my-prov".to_string(),
            keys: vec![make_raw_key_entry("k1", &sk)],
            list_error: None,
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();

        let fields = Arc::new(Mutex::new(Vec::new()));
        let layer = FieldCapture { fields: fields.clone() };
        let subscriber = tracing_subscriber::registry().with(layer);
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        ksm.load_all(&mut km).await.unwrap();

        let captured = fields.lock();
        assert!(
            captured.iter().any(|(span, field, value)| span == "secret_provider.list_keys"
                && field == "provider.name"
                && value == "my-prov"),
            "Expected provider.name=my-prov on list_keys span, got: {:?}",
            *captured
        );
    }

    #[tokio::test]
    async fn test_metrics_keys_loaded_after_successful_load() {
        let sk1 = SecretKey::generate();
        let sk2 = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "metrics-test-loaded".to_string(),
            keys: vec![make_raw_key_entry("k1", &sk1), make_raw_key_entry("k2", &sk2)],
            list_error: None,
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();
        ksm.load_all(&mut km).await.unwrap();

        let value = ksm.metrics.keys_loaded.with_label_values(&["metrics-test-loaded"]).get();
        assert_eq!(value, 2.0, "Expected 2 keys loaded for metrics-test-loaded");
    }

    #[tokio::test]
    async fn test_metrics_errors_total_after_fetch_failure() {
        let sk = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "metrics-test-err".to_string(),
            keys: vec![
                make_raw_key_entry("ok-key", &sk),
                (
                    SecretKeyEntry { id: "bad-key".to_string(), pubkey_hex: None },
                    Err(SecretProviderError::Provider("fail".into())),
                ),
            ],
            list_error: None,
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();
        ksm.load_all(&mut km).await.unwrap();

        let errors = ksm.metrics.errors.with_label_values(&["metrics-test-err", "provider"]).get();
        assert_eq!(errors, 1, "Expected error counter to increment by 1");
    }

    #[tokio::test]
    async fn test_metrics_load_duration_recorded() {
        let sk = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "metrics-test-dur".to_string(),
            keys: vec![make_raw_key_entry("k1", &sk)],
            list_error: None,
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();
        ksm.load_all(&mut km).await.unwrap();

        let observed =
            ksm.metrics.load_duration.with_label_values(&["metrics-test-dur"]).get_sample_count();
        assert_eq!(observed, 1, "Expected one duration observation");
    }

    #[tokio::test]
    async fn test_metrics_errors_total_on_list_keys_failure() {
        let provider = MockSecretProvider {
            name: "metrics-list-fail".to_string(),
            keys: vec![],
            list_error: Some(SecretProviderError::Auth("forbidden".into())),
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();
        let result = ksm.load_all(&mut km).await;

        assert!(result.is_err());
        let errors = ksm.metrics.errors.with_label_values(&["metrics-list-fail", "auth"]).get();
        assert_eq!(errors, 1, "Expected errors_total to increment on list_keys failure");
        let observed =
            ksm.metrics.load_duration.with_label_values(&["metrics-list-fail"]).get_sample_count();
        assert_eq!(observed, 1, "Expected duration to be recorded on list_keys failure");
    }

    #[tokio::test]
    async fn test_metrics_keys_loaded_zero_for_empty_provider() {
        let provider = MockSecretProvider {
            name: "metrics-test-empty".to_string(),
            keys: vec![],
            list_error: None,
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();
        ksm.load_all(&mut km).await.unwrap();

        let value = ksm.metrics.keys_loaded.with_label_values(&["metrics-test-empty"]).get();
        assert_eq!(value, 0.0, "Expected 0 keys loaded for empty provider");
    }

    // ── SEC-1b: deletion denylist ─────────────────────────────────────────

    #[tokio::test]
    async fn test_deleted_secret_provider_key_not_resurrected_on_reload() {
        let sk_deleted = SecretKey::generate();
        let sk_kept = SecretKey::generate();
        let pk_deleted = sk_deleted.public_key().to_bytes();
        let pk_kept = sk_kept.public_key().to_bytes();

        let provider = MockSecretProvider {
            name: "gcp-sim".to_string(),
            keys: vec![
                make_raw_key_entry("deleted-key", &sk_deleted),
                make_raw_key_entry("kept-key", &sk_kept),
            ],
            list_error: None,
        };

        // First load: both keys present (no denylist)
        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();
        let summary = ksm.load_all(&mut km).await.expect("initial load");
        assert_eq!(summary.per_provider[0].loaded, 2);
        assert!(km.contains(&pk_deleted));
        assert!(km.contains(&pk_kept));

        // Simulate Keymanager DELETE: remove from registry + denylist the pubkey
        assert!(km.remove(&pk_deleted));
        let mut denylist = HashSet::new();
        denylist.insert(pk_deleted);

        // Simulated restart: same provider still lists both keys
        let provider2 = MockSecretProvider {
            name: "gcp-sim".to_string(),
            keys: vec![
                make_raw_key_entry("deleted-key", &sk_deleted),
                make_raw_key_entry("kept-key", &sk_kept),
            ],
            list_error: None,
        };
        let ksm2 = KeySourceManager::for_test(vec![Box::new(provider2)]);
        let mut km2 = KeyManager::new();
        let summary2 =
            ksm2.load_all_except(&mut km2, Some(&denylist)).await.expect("reload with denylist");

        assert_eq!(summary2.per_provider[0].loaded, 1, "only the never-deleted key loads");
        assert_eq!(summary2.per_provider[0].skipped, 1, "denylisted key is skipped");
        assert!(!km2.contains(&pk_deleted), "deleted key must not resurrect");
        assert!(km2.contains(&pk_kept), "never-deleted key must load normally");
    }

    #[tokio::test]
    async fn test_never_deleted_key_loads_normally() {
        let sk = SecretKey::generate();
        let pk = sk.public_key().to_bytes();
        let other = SecretKey::generate().public_key().to_bytes();

        let provider = MockSecretProvider {
            name: "gcp-sim".to_string(),
            keys: vec![make_raw_key_entry("only-key", &sk)],
            list_error: None,
        };
        let mut denylist = HashSet::new();
        denylist.insert(other); // unrelated deleted key

        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let mut km = KeyManager::new();
        let summary = ksm.load_all_except(&mut km, Some(&denylist)).await.unwrap();
        assert_eq!(summary.per_provider[0].loaded, 1);
        assert_eq!(summary.per_provider[0].skipped, 0);
        assert!(km.contains(&pk));
    }

    // ── RF4-14: shared fetch_provider_keys pipeline ───────────────────────

    /// Hung mock: `fetch_key` never completes until the per-key timeout fires.
    struct HungSecretProvider {
        name: String,
        entry_ids: Vec<String>,
        fetch_calls: Arc<Mutex<u32>>,
    }

    #[async_trait::async_trait]
    impl SecretProvider for HungSecretProvider {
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
            *self.fetch_calls.lock() += 1;
            // Sleep longer than any test timeout; with tokio::time::pause the
            // timeout future advances without waiting wall-clock.
            tokio::time::sleep(Duration::from_secs(3600)).await;
            Err(SecretProviderError::Provider("unreachable".into()))
        }
    }

    /// Counts `fetch_key` invocations; material is always a valid raw key.
    struct CountingSecretProvider {
        name: String,
        keys: Vec<(SecretKeyEntry, SecretKey)>,
        fetch_calls: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait::async_trait]
    impl SecretProvider for CountingSecretProvider {
        fn name(&self) -> &str {
            &self.name
        }

        async fn list_keys(&self) -> Result<Vec<SecretKeyEntry>, SecretProviderError> {
            Ok(self
                .keys
                .iter()
                .map(|(e, _)| SecretKeyEntry { id: e.id.clone(), pubkey_hex: e.pubkey_hex.clone() })
                .collect())
        }

        async fn fetch_key(&self, id: &str) -> Result<KeyMaterial, SecretProviderError> {
            self.fetch_calls.lock().push(id.to_string());
            for (entry, sk) in &self.keys {
                if entry.id == id {
                    let bytes: [u8; 32] = sk.to_bytes();
                    return Ok(KeyMaterial::raw_key(&bytes));
                }
            }
            Err(SecretProviderError::NotFound(format!("key {id} not found")))
        }
    }

    /// RED first (RF4-14): boot must bound hung providers with a per-key timeout.
    #[tokio::test]
    async fn test_boot_fetch_times_out_on_hung_provider() {
        tokio::time::pause();

        let fetch_calls = Arc::new(Mutex::new(0u32));
        let hung = HungSecretProvider {
            name: "hung-boot".to_string(),
            entry_ids: vec!["slow-key".to_string()],
            fetch_calls: fetch_calls.clone(),
        };
        // A healthy key must still load when the hung key times out.
        let sk_ok = SecretKey::generate();
        let healthy = MockSecretProvider {
            name: "healthy-boot".to_string(),
            keys: vec![make_raw_key_entry("ok-key", &sk_ok)],
            list_error: None,
        };

        let ksm = KeySourceManager::for_test(vec![Box::new(hung), Box::new(healthy)])
            .with_fetch_timeout(Duration::from_secs(5));
        let mut km = KeyManager::new();

        let wall = Instant::now();
        let summary = ksm.load_all(&mut km).await.expect("boot continues after hung key timeout");
        let wall_elapsed = wall.elapsed();

        assert!(
            wall_elapsed < Duration::from_secs(2),
            "boot wall-clock must stay bounded under time pause, got {wall_elapsed:?}"
        );
        assert_eq!(*fetch_calls.lock(), 1, "hung provider must still be contacted");
        assert_eq!(km.len(), 1, "healthy key must load");
        assert!(km.contains(&sk_ok.public_key().to_bytes()));

        let hung_summary =
            summary.per_provider.iter().find(|p| p.name == "hung-boot").expect("hung summary");
        assert_eq!(hung_summary.loaded, 0);
        assert_eq!(hung_summary.skipped, 1);
        assert!(
            hung_summary.errors.iter().any(|e| e.contains("timed out")),
            "timeout must be recorded as an error: {:?}",
            hung_summary.errors
        );

        let errors = ksm.metrics.errors.with_label_values(&["hung-boot", "timeout"]).get();
        assert_eq!(errors, 1, "timeout must increment rvc_secret_provider_errors_total");
    }

    /// Denylisted pubkey_hex must skip before any `fetch_key` is issued.
    #[tokio::test]
    async fn test_denylisted_key_skipped_before_fetch_issued() {
        let sk_denied = SecretKey::generate();
        let sk_ok = SecretKey::generate();
        let pk_denied = sk_denied.public_key().to_bytes();
        let pubkey_hex = format!("0x{}", hex::encode(pk_denied));

        let sk_ok_pk = sk_ok.public_key().to_bytes();
        let fetch_calls = Arc::new(Mutex::new(Vec::new()));
        let provider = CountingSecretProvider {
            name: "count-deny".to_string(),
            keys: vec![
                (
                    SecretKeyEntry { id: "denied-key".to_string(), pubkey_hex: Some(pubkey_hex) },
                    sk_denied,
                ),
                (SecretKeyEntry { id: "ok-key".to_string(), pubkey_hex: None }, sk_ok),
            ],
            fetch_calls: fetch_calls.clone(),
        };

        let mut denylist = HashSet::new();
        denylist.insert(pk_denied);

        let ksm =
            KeySourceManager::from_arc(vec![Arc::new(provider)], SecretProviderMetrics::for_test());
        let mut km = KeyManager::new();
        let summary = ksm.load_all_except(&mut km, Some(&denylist)).await.unwrap();

        let calls = fetch_calls.lock().clone();
        assert!(
            !calls.iter().any(|id| id == "denied-key"),
            "denylisted key must not be fetched, calls={calls:?}"
        );
        assert!(calls.iter().any(|id| id == "ok-key"), "non-denied key must be fetched");
        assert_eq!(summary.per_provider[0].skipped, 1);
        assert_eq!(summary.per_provider[0].loaded, 1);
        assert!(km.contains(&sk_ok_pk));
        assert!(!km.contains(&pk_denied));
    }

    fn shared_pipeline_fixture(
        sk1: &SecretKey,
        sk2: &SecretKey,
    ) -> Vec<(SecretKeyEntry, Result<KeyMaterial, SecretProviderError>)> {
        let pk_denied = sk2.public_key().to_bytes();
        let bytes1: [u8; 32] = sk1.to_bytes();
        let bytes2: [u8; 32] = sk2.to_bytes();
        let hex = format!("0x{}", hex::encode(pk_denied));
        vec![
            (
                SecretKeyEntry { id: "k1".to_string(), pubkey_hex: None },
                Ok(KeyMaterial::raw_key(&bytes1)),
            ),
            (
                SecretKeyEntry { id: "k2".to_string(), pubkey_hex: Some(hex) },
                Ok(KeyMaterial::raw_key(&bytes2)),
            ),
            (
                SecretKeyEntry { id: "k3".to_string(), pubkey_hex: None },
                Err(SecretProviderError::Provider("boom".into())),
            ),
        ]
    }

    /// Boot and refresh share one pipeline: identical fixture → identical fetch summary.
    #[tokio::test]
    async fn test_boot_and_refresh_share_one_fetch_pipeline() {
        let sk1 = SecretKey::generate();
        let sk2 = SecretKey::generate();
        let pk_denied = sk2.public_key().to_bytes();

        let boot_provider = MockSecretProvider {
            name: "shared-pipe".to_string(),
            keys: shared_pipeline_fixture(&sk1, &sk2),
            list_error: None,
        };
        let refresh_provider = MockSecretProvider {
            name: "shared-pipe".to_string(),
            keys: shared_pipeline_fixture(&sk1, &sk2),
            list_error: None,
        };

        let mut denylist = HashSet::new();
        denylist.insert(pk_denied);

        let ksm = KeySourceManager::for_test(vec![Box::new(boot_provider)]);
        let mut km = KeyManager::new();
        let boot_summary = ksm.load_all_except(&mut km, Some(&denylist)).await.unwrap();
        let boot = &boot_summary.per_provider[0];

        let deny: crate::refresh::DenylistCheck = Arc::new(move |pk: &[u8; 48]| *pk == pk_denied);
        let cancel = tokio_util::sync::CancellationToken::new();
        let mut refresh = crate::RefreshService::with_denylist(
            vec![Arc::new(refresh_provider)],
            HashSet::new(),
            Some(deny),
            Duration::from_secs(60),
            cancel,
            SecretProviderMetrics::for_test(),
        );
        let refresh_keys = refresh.refresh().await;

        // Same loaded/skipped semantics: 1 loaded (sk1), 1 early-deny skip (sk2), 1 error skip.
        assert_eq!(boot.loaded, 1);
        assert_eq!(boot.skipped, 2);
        assert_eq!(boot.errors.len(), 1);
        assert_eq!(
            refresh_keys.len(),
            boot.loaded,
            "refresh must surface the same non-denied successes as boot"
        );
        assert_eq!(refresh_keys[0].public_key().to_bytes(), sk1.public_key().to_bytes());
        assert_eq!(km.len(), 1);
        assert!(km.contains(&sk1.public_key().to_bytes()));
    }

    // ── W4-K3c: decrypts leave the runtime, capped at two ────────────────

    const CAP_HANG: Duration = Duration::from_secs(30);
    const CAP_ENTRIES: usize = 4;

    #[derive(Clone, Copy, Default)]
    struct Tally {
        arrived: usize,
        queued: usize,
        fetch_waiting: usize,
        in_flight: usize,
        peak: usize,
    }

    struct Observed {
        arrived: usize,
        queued: usize,
        fetch_waiting: usize,
        peak: usize,
        loaded: usize,
    }

    struct CapProbe {
        tx: tokio::sync::watch::Sender<Tally>,
        gate: Arc<(StdMutex<bool>, Condvar)>,
        runtime_thread: ThreadId,
    }

    fn adjust(slot: &mut usize, delta: isize) {
        if delta >= 0 {
            *slot += usize::try_from(delta).unwrap_or(0);
        } else {
            *slot = slot.saturating_sub(usize::try_from(-delta).unwrap_or(0));
        }
    }

    impl DecryptProbe for CapProbe {
        fn fetch_queued(&self, delta: isize) {
            self.tx.send_modify(|tally| adjust(&mut tally.fetch_waiting, delta));
        }

        fn queued(&self, delta: isize) {
            self.tx.send_modify(|tally| adjust(&mut tally.queued, delta));
        }

        fn before_convert(&self) {
            // An inline conversion (runtime thread) is not a parked arrival.
            // Parking it would block the runtime and hang the harness.
            if std::thread::current().id() == self.runtime_thread {
                return;
            }
            self.tx.send_modify(|tally| {
                tally.arrived += 1;
                tally.in_flight += 1;
                tally.peak = tally.peak.max(tally.in_flight);
            });
            let (lock, cv) = &*self.gate;
            let mut open = lock.lock().unwrap_or_else(|err| err.into_inner());
            while !*open {
                open = cv.wait(open).unwrap_or_else(|err| err.into_inner());
            }
            drop(open);
            self.tx.send_modify(|tally| {
                tally.in_flight = tally.in_flight.saturating_sub(1);
            });
        }
    }

    /// Opens the gate on drop, including panic and the hang-guard timeout.
    struct GateGuard {
        gate: Arc<(StdMutex<bool>, Condvar)>,
    }

    impl Drop for GateGuard {
        fn drop(&mut self) {
            let (lock, cv) = &*self.gate;
            let mut open = lock.lock().unwrap_or_else(|err| err.into_inner());
            *open = true;
            cv.notify_all();
        }
    }

    fn cap_manager(
        name: &str,
        keys: Vec<(SecretKeyEntry, Result<KeyMaterial, SecretProviderError>)>,
    ) -> KeySourceManager {
        KeySourceManager::for_test(vec![Box::new(MockSecretProvider {
            name: name.to_string(),
            keys,
            list_error: None,
        })])
    }

    async fn run_cap_probe<F>(build: F, submitted: usize) -> Observed
    where
        F: FnOnce(
            Vec<(SecretKeyEntry, Result<KeyMaterial, SecretProviderError>)>,
        ) -> KeySourceManager,
    {
        let runtime_thread = std::thread::current().id();
        let (tx, mut rx) = tokio::sync::watch::channel(Tally::default());
        let gate = Arc::new((StdMutex::new(false), Condvar::new()));
        let probe = Arc::new(CapProbe { tx, gate: Arc::clone(&gate), runtime_thread });
        let guard = GateGuard { gate };

        let mut entries = Vec::with_capacity(submitted);
        for index in 0..submitted {
            let sk = SecretKey::generate();
            entries.push(make_raw_key_entry(&format!("cap-{index}"), &sk));
        }
        let manager = build(entries).with_decrypt_probe(probe);
        let mut km = KeyManager::new();
        let (tally, summary_loaded) = {
            let load = manager.load_all(&mut km);
            tokio::pin!(load);

            // First time every entry is parked, queued for a decrypt permit, or
            // waiting for a fetch permit. That state is stable: parked threads
            // cannot leave, and a queued task cannot take a permit, until the gate
            // opens. Inline conversions never park, so the load finishes first.
            let finished = tokio::select! {
                result = load.as_mut() => Some(result),
                _ = rx.wait_for(move |tally| {
                    tally.arrived + tally.queued + tally.fetch_waiting == submitted
                }) => None,
            };
            let tally = *rx.borrow();
            drop(guard);
            let summary = match finished {
                Some(result) => result.expect("load"),
                None => load.await.expect("load"),
            };
            let summary_loaded =
                summary.per_provider.iter().map(|provider| provider.loaded).sum::<usize>();
            (tally, summary_loaded)
        };
        assert_eq!(km.len(), summary_loaded);
        Observed {
            arrived: tally.arrived,
            queued: tally.queued,
            fetch_waiting: tally.fetch_waiting,
            peak: tally.peak,
            loaded: km.len(),
        }
    }

    async fn observe_cap<F>(build: F) -> Observed
    where
        F: FnOnce(
            Vec<(SecretKeyEntry, Result<KeyMaterial, SecretProviderError>)>,
        ) -> KeySourceManager,
    {
        match tokio::time::timeout(CAP_HANG, run_cap_probe(build, CAP_ENTRIES)).await {
            Ok(observed) => observed,
            Err(_elapsed) => panic!("cap harness hang guard"),
        }
    }

    struct ThreadProbe {
        ids: Arc<StdMutex<Vec<ThreadId>>>,
    }

    impl DecryptProbe for ThreadProbe {
        fn before_convert(&self) {
            self.ids
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(std::thread::current().id());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn decrypts_run_off_the_runtime_thread() {
        let runtime_thread = std::thread::current().id();
        let ids = Arc::new(StdMutex::new(Vec::new()));
        let mut keys = Vec::new();
        for index in 0..3 {
            let sk = SecretKey::generate();
            keys.push(make_raw_key_entry(&format!("off-thread-{index}"), &sk));
        }
        let ksm = cap_manager("off-thread", keys)
            .with_decrypt_probe(Arc::new(ThreadProbe { ids: Arc::clone(&ids) }));
        let mut km = KeyManager::new();
        let summary = ksm.load_all(&mut km).await.expect("load");

        assert_eq!(summary.per_provider[0].loaded, 3);
        assert_eq!(km.len(), 3);
        let recorded = ids.lock().unwrap_or_else(|err| err.into_inner());
        assert_eq!(recorded.len(), 3);
        assert!(recorded.iter().all(|id| *id != runtime_thread));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn keystore_material_converts_off_the_runtime_thread() {
        let runtime_thread = std::thread::current().id();
        let ids = Arc::new(StdMutex::new(Vec::new()));
        let password = Zeroizing::new("not-logged".to_string());
        let provider = MockSecretProvider {
            name: "keystore-thread".to_string(),
            keys: vec![(
                SecretKeyEntry { id: "ks".to_string(), pubkey_hex: None },
                Ok(KeyMaterial::Keystore {
                    keystore_json: Zeroizing::new("{".to_string()),
                    password,
                }),
            )],
            list_error: None,
        };
        let ksm = KeySourceManager::for_test(vec![Box::new(provider)])
            .with_decrypt_probe(Arc::new(ThreadProbe { ids: Arc::clone(&ids) }));
        let mut km = KeyManager::new();
        let summary = ksm.load_all(&mut km).await.expect("load");

        assert_eq!(summary.per_provider[0].loaded, 0);
        assert_eq!(summary.per_provider[0].skipped, 1);
        assert!(km.is_empty());
        let recorded = ids.lock().unwrap_or_else(|err| err.into_inner());
        assert_eq!(recorded.len(), 1);
        assert_ne!(recorded[0], runtime_thread);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sibling_task_runs_while_a_decrypt_is_in_flight() {
        match tokio::time::timeout(CAP_HANG, sibling_during_decrypt()).await {
            Ok(()) => {}
            Err(_elapsed) => panic!("cap harness hang guard"),
        }
    }

    async fn sibling_during_decrypt() {
        let runtime_thread = std::thread::current().id();
        let (tx, mut rx) = tokio::sync::watch::channel(Tally::default());
        let gate = Arc::new((StdMutex::new(false), Condvar::new()));
        let probe = Arc::new(CapProbe { tx, gate: Arc::clone(&gate), runtime_thread });
        let guard = GateGuard { gate };
        let sk = SecretKey::generate();
        let pk = sk.public_key().to_bytes();
        let ksm = cap_manager("sibling-decrypt", vec![make_raw_key_entry("only", &sk)])
            .with_decrypt_probe(probe);
        let mut km = KeyManager::new();
        let summary = {
            let load = ksm.load_all(&mut km);
            tokio::pin!(load);

            tokio::select! {
                _ = rx.wait_for(|tally| tally.arrived >= 1 && tally.in_flight >= 1) => {}
                _ = load.as_mut() => panic!("load finished before a decrypt parked off the runtime"),
            }
            let progressed = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&progressed);
            let sibling = tokio::spawn(async move {
                flag.store(true, Ordering::SeqCst);
            });
            sibling.await.expect("sibling joins");
            assert!(progressed.load(Ordering::SeqCst));
            assert!(rx.borrow().in_flight >= 1);
            drop(guard);
            load.await.expect("load")
        };
        assert_eq!(summary.per_provider[0].loaded, 1);
        assert_eq!(km.len(), 1);
        assert!(km.contains(&pk));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn decrypt_concurrency_is_capped_at_two() {
        let observed = observe_cap(|keys| cap_manager("cap-two", keys)).await;
        assert_eq!(
            (
                observed.arrived,
                observed.queued,
                observed.fetch_waiting,
                observed.peak,
                observed.loaded
            ),
            (2, 2, 0, 2, CAP_ENTRIES),
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cap_probe_reports_the_configured_cap() {
        for cap in [1usize, 3, 4] {
            let observed = observe_cap(|keys| {
                cap_manager(&format!("cap-{cap}"), keys).with_decrypt_concurrency(cap)
            })
            .await;
            let parked = cap.min(CAP_ENTRIES);
            assert_eq!(
                (observed.arrived, observed.queued, observed.peak, observed.loaded),
                (parked, CAP_ENTRIES - parked, parked, CAP_ENTRIES),
                "cap {cap}",
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetch_permit_is_released_before_the_decrypt_wait() {
        let observed =
            observe_cap(|keys| cap_manager("cap-fetch", keys).with_fetch_concurrency(2)).await;
        assert_eq!(
            (
                observed.arrived,
                observed.queued,
                observed.fetch_waiting,
                observed.peak,
                observed.loaded
            ),
            (2, 2, 0, 2, CAP_ENTRIES),
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn decrypt_limiter_has_a_floor_and_maps_a_closed_pool() {
        let limiter = DecryptLimiter::new(0);
        assert_eq!(limiter.inner.available_permits(), 1);
        limiter.inner.close();
        let err = limiter.acquire().await.expect_err("closed pool returns");
        assert!(matches!(err, SecretProviderError::Provider(_)));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn closed_decrypt_pool_skips_the_key_without_panic() {
        let sk = SecretKey::generate();
        let ksm = cap_manager("decrypt-closed", vec![make_raw_key_entry("closed-key", &sk)]);
        ksm.decrypt_limiter.inner.close();
        let mut km = KeyManager::new();
        let (events, _guard) = capture_events();
        let summary = ksm.load_all(&mut km).await.expect("closed pool is a typed error");
        assert_eq!(summary.per_provider[0].loaded, 0);
        assert_eq!(summary.per_provider[0].skipped, 1);
        assert!(km.is_empty());
        let events = events.lock();
        assert!(
            events.iter().all(|event| event.level != tracing::Level::ERROR),
            "a closed decrypt pool is not a fetch error"
        );
        let warned = events
            .iter()
            .filter(|event| {
                event.level == tracing::Level::WARN
                    && event.field("message") == Some("Key fetch failure")
            })
            .count();
        assert_eq!(warned, 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn decrypt_error_releases_the_permit_and_stays_typed() {
        let password = Zeroizing::new("not-a-logged-password".to_string());
        let err = convert_key_material(
            "bad-keystore",
            KeyMaterial::Keystore {
                keystore_json: Zeroizing::new("{".to_string()),
                password: password.clone(),
            },
        )
        .expect_err("malformed keystore");
        assert!(matches!(
            err,
            SecretProviderError::DecryptionFailed { ref id, .. } if id == "bad-keystore"
        ));

        let provider = MockSecretProvider {
            name: "decrypt-err".to_string(),
            keys: vec![(
                SecretKeyEntry { id: "bad-keystore".to_string(), pubkey_hex: None },
                Ok(KeyMaterial::Keystore {
                    keystore_json: Zeroizing::new("{".to_string()),
                    password,
                }),
            )],
            list_error: None,
        };
        let ksm = KeySourceManager::for_test(vec![Box::new(provider)]);
        let before = ksm.decrypt_limiter.inner.available_permits();
        let mut km = KeyManager::new();
        let summary = ksm.load_all(&mut km).await.expect("decrypt error is skipped");
        assert_eq!(summary.per_provider[0].loaded, 0);
        assert_eq!(summary.per_provider[0].skipped, 1);
        assert!(km.is_empty());
        assert_eq!(ksm.decrypt_limiter.inner.available_permits(), before);
        assert_eq!(before, DEFAULT_DECRYPT_CONCURRENCY);
    }

    struct PanicProbe;

    impl DecryptProbe for PanicProbe {
        fn before_convert(&self) {
            panic!("decrypt blocked");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn decrypt_panic_releases_the_permit_and_skips_the_key() {
        let sk = SecretKey::generate();
        let ksm = cap_manager("decrypt-panic", vec![make_raw_key_entry("panic-key", &sk)])
            .with_decrypt_probe(Arc::new(PanicProbe));
        let mut km = KeyManager::new();
        let summary = ksm.load_all(&mut km).await.expect("blocking panic stays off the runtime");
        assert_eq!(summary.per_provider[0].loaded, 0);
        assert_eq!(summary.per_provider[0].skipped, 1);
        assert_eq!(summary.per_provider[0].errors.len(), 1);
        assert!(summary.per_provider[0].errors[0].ends_with(" panicked"));
        assert_eq!(errors_total(&ksm.metrics, "decrypt-panic", "task_panic"), 1);
        assert!(km.is_empty());
        assert!(!km.contains(&sk.public_key().to_bytes()));
        assert_eq!(ksm.decrypt_limiter.inner.available_permits(), DEFAULT_DECRYPT_CONCURRENCY);
    }

    // ── Follow-ups of the decrypt pool review ─────────────────────────────

    struct CapturedEvent {
        level: tracing::Level,
        span: Option<String>,
        fields: Vec<(String, String)>,
    }

    impl CapturedEvent {
        fn field(&self, name: &str) -> Option<&str> {
            self.fields
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.trim_matches('"'))
        }
    }

    struct EventCapture {
        events: Arc<Mutex<Vec<CapturedEvent>>>,
    }

    impl<S> tracing_subscriber::Layer<S> for EventCapture
    where
        S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut fields = Vec::new();
            event.record(&mut PairVisitor(&mut fields));
            let span = ctx.event_span(event).map(|span| span.name().to_string());
            self.events.lock().push(CapturedEvent {
                level: *event.metadata().level(),
                span,
                fields,
            });
        }
    }

    struct PairVisitor<'a>(&'a mut Vec<(String, String)>);

    impl tracing::field::Visit for PairVisitor<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push((field.name().to_string(), format!("{value:?}")));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.push((field.name().to_string(), value.to_string()));
        }
    }

    fn capture_events() -> (Arc<Mutex<Vec<CapturedEvent>>>, tracing::subscriber::DefaultGuard) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let layer = EventCapture { events: Arc::clone(&events) };
        let guard = tracing::subscriber::set_default(tracing_subscriber::registry().with(layer));
        tracing::callsite::rebuild_interest_cache();
        (events, guard)
    }

    fn errors_total(metrics: &SecretProviderMetrics, source: &str, error_type: &str) -> u64 {
        metrics.errors.with_label_values(&[source, error_type]).get()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_task_panic_logs_the_kind_and_not_the_payload() {
        let err = tokio::spawn(async { panic!("sentinel-913-payload") })
            .await
            .expect_err("the task panics");
        let source = "task-failure-panic";
        let (events, _guard) = capture_events();
        let mut skipped = 0;
        let mut errors = Vec::new();

        let metrics = SecretProviderMetrics::for_test();
        record_task_failure(&metrics, source, &err, &mut skipped, &mut errors);

        assert_eq!(skipped, 1);
        assert_eq!(errors, [format!("task {} panicked", err.id())]);
        assert_eq!(errors_total(&metrics, source, "task_panic"), 1);
        assert_eq!(errors_total(&metrics, source, "task_cancelled"), 0);
        let events = events.lock();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].level, tracing::Level::WARN);
        assert_eq!(events[0].field("kind"), Some("panicked"));
        assert_eq!(events[0].field("task_id"), Some(err.id().to_string().as_str()));
        assert!(
            events[0].fields.iter().all(|(_, value)| !value.contains("sentinel")),
            "the panic payload is not logged: {:?}",
            events[0].fields
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_cancelled_task_is_counted_apart_from_a_panic() {
        let handle = tokio::spawn(std::future::pending::<()>());
        handle.abort();
        let err = handle.await.expect_err("the task is cancelled");
        let source = "task-failure-cancel";
        let (events, _guard) = capture_events();
        let mut skipped = 0;
        let mut errors = Vec::new();

        let metrics = SecretProviderMetrics::for_test();
        record_task_failure(&metrics, source, &err, &mut skipped, &mut errors);

        assert_eq!(skipped, 1);
        assert_eq!(errors, [format!("task {} cancelled", err.id())]);
        assert_eq!(errors_total(&metrics, source, "task_cancelled"), 1);
        assert_eq!(errors_total(&metrics, source, "task_panic"), 0);
        assert_eq!(events.lock()[0].field("kind"), Some("cancelled"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_panic_in_the_conversion_is_a_task_panic_outcome() {
        let sk = SecretKey::generate();
        let limiter =
            DecryptLimiter::new(DEFAULT_DECRYPT_CONCURRENCY).with_probe(Arc::new(PanicProbe));
        let material = KeyMaterial::raw_key(&sk.to_bytes());

        let outcome = convert_with_decrypt_permit(&limiter, "panic-key", material).await;

        assert!(
            matches!(outcome, FetchOutcome::TaskPanic(ref err) if err.is_panic()),
            "a panic in the blocking body is a TaskPanic outcome"
        );
        assert_eq!(limiter.available_permits(), DEFAULT_DECRYPT_CONCURRENCY);
    }

    #[test]
    fn permit_counts_are_clamped_to_the_semaphore_limit() {
        assert_eq!(permit_count(0), 1);
        assert_eq!(permit_count(3), 3);
        assert_eq!(permit_count(usize::MAX), tokio::sync::Semaphore::MAX_PERMITS);
        let built = std::panic::catch_unwind(|| DecryptLimiter::new(usize::MAX));
        assert!(built.is_ok(), "a decrypt limiter above the semaphore limit is clamped");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_concurrency_above_the_semaphore_limit_still_loads_the_key() {
        let sk = SecretKey::generate();
        let ksm = cap_manager("permit-clamp", vec![make_raw_key_entry("clamp-key", &sk)])
            .with_fetch_concurrency(usize::MAX)
            .with_decrypt_concurrency(usize::MAX);
        assert_eq!(ksm.decrypt_limiter.available_permits(), tokio::sync::Semaphore::MAX_PERMITS);
        let pubkey = sk.public_key().to_bytes();

        let joined = tokio::spawn(async move {
            let mut km = KeyManager::new();
            let summary = ksm.load_all(&mut km).await.expect("load");
            (summary.per_provider[0].loaded, km.contains(&pubkey))
        })
        .await;

        assert!(joined.is_ok(), "the fetch semaphore above its limit is clamped, not a panic");
        assert_eq!(joined.ok(), Some((1, true)));
    }

    #[test]
    fn one_limiter_holds_at_most_two_gib_of_scrypt_memory() {
        let bound = DEFAULT_DECRYPT_CONCURRENCY as u64 * crypto::MAX_KDF_WORKING_SET_BYTES;
        assert_eq!(bound, 2 << 30);
    }

    fn cheap_keystore_json(kdf: crypto::EncryptionKdf) -> serde_json::Value {
        let sk = SecretKey::generate();
        let keystore = Keystore::encrypt(&sk, b"pw", "", kdf).expect("encrypt keystore");
        serde_json::from_str(&keystore.to_json().expect("keystore json")).expect("json value")
    }

    #[test]
    fn keystore_errors_do_not_quote_the_document() {
        let scrypt =
            cheap_keystore_json(crypto::EncryptionKdf::ScryptWith { n: 2, r: 1, p: 1, dklen: 32 });
        let pbkdf2 =
            cheap_keystore_json(crypto::EncryptionKdf::Pbkdf2With { c: 10_000, dklen: 32 });
        let cases = [
            (&scrypt, "/crypto/kdf/function", "unsupported KDF function"),
            (&scrypt, "/crypto/cipher/function", "unsupported cipher function"),
            (&scrypt, "/crypto/checksum/function", "unsupported checksum function"),
            (&scrypt, "/crypto/kdf/params/salt", "invalid hex encoding"),
            (&pbkdf2, "/crypto/kdf/params/prf", "key derivation failed"),
        ];
        for (template, pointer, reason) in cases {
            let mut json = template.clone();
            *json.pointer_mut(pointer).expect(pointer) = "marker".into();
            let material = KeyMaterial::Keystore {
                keystore_json: Zeroizing::new(json.to_string()),
                password: Zeroizing::new("pw".to_string()),
            };

            let err = convert_key_material("ks-id", material).expect_err(pointer);

            let text = format!("{err} {err:?}");
            assert!(text.contains(reason), "{pointer}: {text}");
            assert!(!text.contains("marker") && !text.contains("'m'"), "{pointer}: {text}");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_scrypt_keystore_loads_through_the_blocking_conversion() {
        let runtime_thread = std::thread::current().id();
        let ids = Arc::new(StdMutex::new(Vec::new()));
        let sk = SecretKey::generate();
        let provider = MockSecretProvider {
            name: "scrypt-keystore".to_string(),
            keys: vec![(
                SecretKeyEntry { id: "ks".to_string(), pubkey_hex: None },
                Ok(mock::cheap_scrypt_keystore(&sk, "cheap-password")),
            )],
            list_error: None,
        };
        let ksm = KeySourceManager::for_test(vec![Box::new(provider)])
            .with_decrypt_probe(Arc::new(ThreadProbe { ids: Arc::clone(&ids) }));
        let mut km = KeyManager::new();

        let summary = ksm.load_all(&mut km).await.expect("load");

        assert_eq!(summary.per_provider[0].loaded, 1);
        assert!(km.contains(&sk.public_key().to_bytes()));
        let recorded = ids.lock().unwrap_or_else(|err| err.into_inner());
        assert_eq!(recorded.len(), 1);
        assert_ne!(recorded[0], runtime_thread);
    }

    struct SpanProbe {
        runtime_thread: ThreadId,
        spans: Arc<StdMutex<Vec<Option<String>>>>,
    }

    impl DecryptProbe for SpanProbe {
        fn before_convert(&self) {
            if std::thread::current().id() == self.runtime_thread {
                return;
            }
            let span = tracing::Span::current().metadata().map(|meta| meta.name().to_string());
            self.spans.lock().unwrap_or_else(|err| err.into_inner()).push(span);
            tracing::info!("blocking conversion probe");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_conversion_runs_in_the_fetch_span_of_the_callers_dispatcher() {
        let spans = Arc::new(StdMutex::new(Vec::new()));
        let probe =
            SpanProbe { runtime_thread: std::thread::current().id(), spans: Arc::clone(&spans) };
        let sk = SecretKey::generate();
        let ksm = cap_manager("span-probe", vec![make_raw_key_entry("span-key", &sk)])
            .with_decrypt_probe(Arc::new(probe));
        let (events, _guard) = capture_events();
        let mut km = KeyManager::new();

        let summary = ksm.load_all(&mut km).await.expect("load");

        assert_eq!(summary.per_provider[0].loaded, 1);
        let fetch_span = Some("secret_provider.fetch_key".to_string());
        assert_eq!(
            *spans.lock().unwrap_or_else(|err| err.into_inner()),
            std::slice::from_ref(&fetch_span)
        );
        let probe_spans: Vec<_> = events
            .lock()
            .iter()
            .filter(|event| event.field("message") == Some("blocking conversion probe"))
            .map(|event| event.span.clone())
            .collect();
        assert_eq!(probe_spans, [fetch_span], "the caller's capture sees the blocking thread");
    }

    /// Parks each pubkey derivation that runs off the runtime thread until the
    /// gate opens. A derivation on the runtime thread is recorded and not parked,
    /// so a derivation moved back onto the runtime lets the load finish first.
    struct DeriveProbe {
        runtime_thread: ThreadId,
        parked: tokio::sync::watch::Sender<usize>,
        gate: Arc<(StdMutex<bool>, Condvar)>,
        threads: Arc<StdMutex<Vec<ThreadId>>>,
    }

    impl DecryptProbe for DeriveProbe {
        fn before_derive(&self) {
            let thread = std::thread::current().id();
            self.threads.lock().unwrap_or_else(|err| err.into_inner()).push(thread);
            if thread == self.runtime_thread {
                return;
            }
            self.parked.send_modify(|parked| *parked += 1);
            let (lock, cv) = &*self.gate;
            let mut open = lock.lock().unwrap_or_else(|err| err.into_inner());
            while !*open {
                open = cv.wait(open).unwrap_or_else(|err| err.into_inner());
            }
        }
    }

    struct DeriveHarness {
        probe: Arc<DeriveProbe>,
        parked: tokio::sync::watch::Receiver<usize>,
        guard: GateGuard,
        threads: Arc<StdMutex<Vec<ThreadId>>>,
    }

    fn derive_harness() -> DeriveHarness {
        let (tx, parked) = tokio::sync::watch::channel(0);
        let gate = Arc::new((StdMutex::new(false), Condvar::new()));
        let threads = Arc::new(StdMutex::new(Vec::new()));
        let probe = Arc::new(DeriveProbe {
            runtime_thread: std::thread::current().id(),
            parked: tx,
            gate: Arc::clone(&gate),
            threads: Arc::clone(&threads),
        });
        DeriveHarness { probe, parked, guard: GateGuard { gate }, threads }
    }

    /// Wait until `work` parks a pubkey derivation off the runtime, then show
    /// that a sibling task still runs. Opens the gate and returns the output.
    async fn sibling_runs_during_derivation<F: std::future::Future>(
        work: F,
        mut parked: tokio::sync::watch::Receiver<usize>,
        guard: GateGuard,
    ) -> F::Output {
        tokio::pin!(work);
        tokio::select! {
            _ = parked.wait_for(|parked| *parked >= 1) => {}
            _ = work.as_mut() => panic!("the work ended before a pubkey derivation parked off the runtime"),
        }
        let progressed = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&progressed);
        tokio::spawn(async move { flag.store(true, Ordering::SeqCst) })
            .await
            .expect("sibling joins");
        assert!(progressed.load(Ordering::SeqCst), "a sibling task runs during the derivation");
        assert_eq!(*parked.borrow(), 1, "the derivation is still parked");
        drop(guard);
        work.await
    }

    fn assert_derived_off_runtime(threads: &StdMutex<Vec<ThreadId>>, runtime: ThreadId) {
        let threads = threads.lock().unwrap_or_else(|err| err.into_inner());
        assert_eq!(threads.len(), 1, "one derivation for one key");
        assert_ne!(threads[0], runtime, "the pubkey is derived off the runtime thread");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn load_all_derives_the_pubkey_off_the_runtime() {
        let runtime_thread = std::thread::current().id();
        let DeriveHarness { probe, parked, guard, threads } = derive_harness();
        let sk = SecretKey::generate();
        let pk = sk.public_key().to_bytes();
        let ksm = cap_manager("slow-derive", vec![make_raw_key_entry("only", &sk)])
            .with_decrypt_probe(probe);
        let mut km = KeyManager::new();

        let load = sibling_runs_during_derivation(ksm.load_all(&mut km), parked, guard);
        let summary = tokio::time::timeout(CAP_HANG, load)
            .await
            .unwrap_or_else(|_| panic!("derive harness hang guard"))
            .expect("load");

        assert_eq!(summary.per_provider[0].loaded, 1);
        assert_eq!(km.len(), 1);
        assert!(km.contains(&pk));
        assert_derived_off_runtime(&threads, runtime_thread);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn refresh_derives_the_pubkey_off_the_runtime() {
        let runtime_thread = std::thread::current().id();
        let DeriveHarness { probe, parked, guard, threads } = derive_harness();
        let sk = SecretKey::generate();
        let pk = sk.public_key().to_bytes();
        let provider: Arc<dyn SecretProvider> = Arc::new(MockSecretProvider {
            name: "slow-derive-refresh".to_string(),
            keys: vec![make_raw_key_entry("only", &sk)],
            list_error: None,
        });
        let mut service = crate::RefreshService::for_test(
            vec![provider],
            HashSet::new(),
            Duration::from_secs(60),
            tokio_util::sync::CancellationToken::new(),
        )
        .with_decrypt_limiter(DecryptLimiter::new(DEFAULT_DECRYPT_CONCURRENCY).with_probe(probe));

        let refresh = sibling_runs_during_derivation(service.refresh(), parked, guard);
        let new_keys = tokio::time::timeout(CAP_HANG, refresh)
            .await
            .unwrap_or_else(|_| panic!("derive harness hang guard"));

        assert_eq!(new_keys.len(), 1);
        assert_eq!(new_keys[0].public_key().to_bytes(), pk);
        assert_derived_off_runtime(&threads, runtime_thread);
    }

    /// The non-test code of `file`, without comment lines.
    fn production_code(file: &str, test_start: &str) -> Vec<&'static str> {
        let source: &'static str = match file {
            "key_source_manager.rs" => include_str!("key_source_manager.rs"),
            "refresh.rs" => include_str!("refresh.rs"),
            other => panic!("unknown source {other}"),
        };
        let (production, _tests) = source.split_once(test_start).expect("test module marker");
        production.lines().filter(|line| !line.trim_start().starts_with("//")).collect()
    }

    #[test]
    fn the_pipeline_derives_each_pubkey_once_in_the_blocking_conversion() {
        let ksm = production_code(
            "key_source_manager.rs",
            "#[cfg(any(test, feature = \"test-utils\"))]\npub mod mock",
        );
        let refresh = production_code("refresh.rs", "#[cfg(test)]\nmod tests");
        let all: Vec<&str> = ksm.iter().chain(refresh.iter()).copied().collect();

        let rederive: Vec<&&str> = all
            .iter()
            .filter(|line| line.contains(".public_key()") || line.contains("key_manager.insert("))
            .collect();
        assert!(rederive.is_empty(), "async code derives a pubkey again: {rederive:?}");

        let derive: Vec<&&str> =
            all.iter().filter(|line| line.contains("Keypair::from_secret_key")).collect();
        assert_eq!(derive.len(), 1, "one derivation site: {derive:?}");
        if let Err(reason) = derivation_inside_blocking_call(&ksm.join("\n")) {
            panic!("the pubkey is not derived inside the spawn_blocking closure: {reason}");
        }
    }

    const DERIVE: &str = "Keypair::from_secret_key";

    /// The byte range of the argument of the one `spawn_blocking(` call in
    /// `code`, from its `(` to the matching `)`. Parentheses in string literals
    /// do not count. A method chained after the call, for example a `.map`
    /// after its `.await`, is outside the range.
    fn blocking_call_argument(code: &str) -> Result<std::ops::Range<usize>, String> {
        const CALL: &str = "spawn_blocking(";
        let calls: Vec<usize> = code.match_indices(CALL).map(|(at, _)| at).collect();
        let [call] = calls[..] else {
            return Err(format!("expected one {CALL} call, found {}", calls.len()));
        };
        let open = call + CALL.len();
        let mut depth = 1usize;
        let mut in_string = false;
        let mut escaped = false;
        for (offset, ch) in code[open..].char_indices() {
            if in_string {
                match (escaped, ch) {
                    (true, _) => escaped = false,
                    (false, '\\') => escaped = true,
                    (false, '"') => in_string = false,
                    _ => {}
                }
                continue;
            }
            match ch {
                '"' => in_string = true,
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(open..open + offset);
                    }
                }
                _ => {}
            }
        }
        Err(format!("no closing parenthesis for {CALL}"))
    }

    /// `Ok` when `code` derives a pubkey at exactly one place, and that place is
    /// in the argument of its `spawn_blocking` call.
    fn derivation_inside_blocking_call(code: &str) -> Result<(), String> {
        let sites: Vec<usize> = code.match_indices(DERIVE).map(|(at, _)| at).collect();
        let [site] = sites[..] else {
            return Err(format!("expected one {DERIVE}, found {}", sites.len()));
        };
        let argument = blocking_call_argument(code)?;
        if argument.contains(&site) {
            Ok(())
        } else {
            Err(format!("{DERIVE} at byte {site} is outside the closure at {argument:?}"))
        }
    }

    #[test]
    fn the_derivation_guard_rejects_a_derivation_after_the_blocking_call() {
        let inside = r#"
            let joined = tokio::task::spawn_blocking(move || {
                tracing::info!("a ) in a string");
                let converted = convert_key_material(&id, material);
                converted.map(Keypair::from_secret_key)
            })
            .await;
            let summary = load.await;
        "#;
        assert_eq!(derivation_inside_blocking_call(inside), Ok(()));

        let chained_after_await = r#"
            let joined = tokio::task::spawn_blocking(move || {
                convert_key_material(&id, material)
            })
            .await
            .map(|result| result.map(Keypair::from_secret_key));
            let summary = load.await;
        "#;
        assert!(derivation_inside_blocking_call(chained_after_await).is_err());

        let expression_closure_then_match = r#"
            let joined =
                tokio::task::spawn_blocking(move || convert_key_material(&id, material)).await;
            match joined {
                Ok(result) => FetchOutcome::Converted(result.map(Keypair::from_secret_key)),
                Err(err) => FetchOutcome::TaskPanic(err),
            }
        "#;
        assert!(derivation_inside_blocking_call(expression_closure_then_match).is_err());

        let derived_twice = r#"
            let joined = tokio::task::spawn_blocking(move || {
                convert_key_material(&id, material).map(Keypair::from_secret_key)
            })
            .await
            .map(|result| result.map(|kp| Keypair::from_secret_key(kp.into_secret_key())));
        "#;
        assert!(derivation_inside_blocking_call(derived_twice).is_err());
    }
}
