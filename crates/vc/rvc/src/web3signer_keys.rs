//! Keys of the Web3Signer at `--remote-signer-url` (`keymanager.remote_signer_url`).
//!
//! Boot loads the keys that this Web3Signer lists (`bootstrap::keys`). The
//! refresh task of this module lists them again every
//! [`WEB3SIGNER_KEY_REFRESH_INTERVAL`] and admits a key that the Web3Signer
//! got after boot through [`KeyAdmissionService::admit_web3signer_key`].
//! [`Web3SignerKeys`] holds the keys that came from the Web3Signer. The
//! Keymanager API lists them as read-only.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use crypto::{CompositeSigner, PublicKey};
use observability::logging::TruncatedPubkey;
use parking_lot::RwLock;
use remote_signer_client::{fetch_public_keys, RemoteSigner, RemoteSignerConfig};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::bootstrap::{ShutdownTier, TaskExecutor};
use crate::config::{log_url, Config};
use crate::deletion_denylist::DeletionDenylist;
use crate::key_admission::{AdmissionOutcome, KeyAdmissionService};

/// Time between two lists of the Web3Signer keys: one epoch of 32 slots of
/// 12 s. The first list of the task is one interval after the start.
pub const WEB3SIGNER_KEY_REFRESH_INTERVAL: Duration = Duration::from_secs(384);

/// Parse a `publicKeys` entry (`0x` and 96 hex digits).
pub(crate) fn parse_listed_pubkey(entry: &str) -> Option<[u8; 48]> {
    let digits = entry.strip_prefix("0x").unwrap_or(entry);
    hex::decode(digits).ok()?.try_into().ok()
}

/// The keys that rvc loaded from the Web3Signer, and the keys that
/// `DELETE /eth/v1/remotekeys` removed in this run.
///
/// The Keymanager API lists a loaded key as read-only and refuses to delete
/// it. The refresh does not load a removed key again. The loaded keys are at
/// most the keys that the Web3Signer lists. A removed key leaves the removed
/// set when `POST /eth/v1/remotekeys` imports it again.
#[derive(Debug, Default)]
pub struct Web3SignerKeys {
    inner: RwLock<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    /// Loaded keys in load order, for the listing.
    order: Vec<[u8; 48]>,
    loaded: HashSet<[u8; 48]>,
    removed: HashSet<[u8; 48]>,
}

impl Web3SignerKeys {
    /// The registry of the keys that boot loaded.
    pub fn new(keys: impl IntoIterator<Item = [u8; 48]>) -> Self {
        let registry = Self::default();
        for key in keys {
            registry.insert(key);
        }
        registry
    }

    /// The loaded keys, in load order.
    pub fn keys(&self) -> Vec<[u8; 48]> {
        self.inner.read().order.clone()
    }

    /// Whether `pubkey` was loaded from the Web3Signer.
    pub fn contains(&self, pubkey: &[u8; 48]) -> bool {
        self.inner.read().loaded.contains(pubkey)
    }

    /// Add a loaded key. Returns `false` when it is already there.
    pub(crate) fn insert(&self, pubkey: [u8; 48]) -> bool {
        let mut inner = self.inner.write();
        let added = inner.loaded.insert(pubkey);
        if added {
            inner.order.push(pubkey);
        }
        added
    }

    /// Remove a loaded key after a failed admit.
    pub(crate) fn remove(&self, pubkey: &[u8; 48]) {
        let mut inner = self.inner.write();
        if inner.loaded.remove(pubkey) {
            inner.order.retain(|key| key != pubkey);
        }
    }

    /// `DELETE /eth/v1/remotekeys` removed `pubkey`: the refresh must not
    /// load it again in this run.
    pub fn record_removed(&self, pubkey: [u8; 48]) {
        self.inner.write().removed.insert(pubkey);
    }

    /// `POST /eth/v1/remotekeys` imported `pubkey` again.
    pub fn clear_removed(&self, pubkey: &[u8; 48]) {
        self.inner.write().removed.remove(pubkey);
    }

    /// Whether `DELETE /eth/v1/remotekeys` removed `pubkey` in this run.
    pub fn was_removed(&self, pubkey: &[u8; 48]) -> bool {
        self.inner.read().removed.contains(pubkey)
    }

    #[cfg(test)]
    pub(crate) fn removed_len(&self) -> usize {
        self.inner.read().removed.len()
    }
}

/// The result of one [`Web3SignerKeyRefresh::refresh_once`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RefreshCount {
    /// Listed keys that no backend holds and that passed the checks. Each
    /// one goes to an admit, which takes the key-set lock.
    pub candidates: usize,
    /// Candidates that the admit loaded.
    pub admitted: usize,
}

/// Lists the Web3Signer keys again and admits the keys that are new.
pub struct Web3SignerKeyRefresh {
    config: RemoteSignerConfig,
    /// The URL without its credentials, for the log.
    url: String,
    composite_signer: Arc<CompositeSigner>,
    denylist: Arc<DeletionDenylist>,
    admissions: Arc<KeyAdmissionService>,
    keys: Arc<Web3SignerKeys>,
    /// Skipped keys that a warning already named. Only keys of the last list
    /// stay, so the set is at most the size of that list.
    reported: HashSet<[u8; 48]>,
    /// Shutdown. The admit batch checks it before each key.
    cancel: CancellationToken,
}

impl Web3SignerKeyRefresh {
    pub fn new(
        url: &str,
        composite_signer: Arc<CompositeSigner>,
        denylist: Arc<DeletionDenylist>,
        admissions: Arc<KeyAdmissionService>,
        keys: Arc<Web3SignerKeys>,
    ) -> Self {
        Self {
            config: RemoteSignerConfig::new(url),
            url: log_url(url),
            composite_signer,
            denylist,
            admissions,
            keys,
            reported: HashSet::new(),
            cancel: CancellationToken::new(),
        }
    }

    /// List the Web3Signer keys once and admit each listed key that no
    /// backend holds.
    ///
    /// A key that a backend already holds is not a candidate, so a refresh
    /// that finds no new key takes no key-set lock.
    ///
    /// A key that is on the deletion denylist, that `DELETE
    /// /eth/v1/remotekeys` removed in this run, or that is not a BLS key is
    /// not admitted. A key whose denylist check finds the denylist busy with a
    /// file write is left for the next refresh, with no warning. A failed list
    /// is logged, and the next refresh tries again.
    ///
    /// The admits run on the blocking pool: an admit can wait for the key-set
    /// lock while a keystore import writes files. The batch stops before the
    /// next key when the shutdown token fires, so a shutdown waits for at most
    /// one admit. Each key gets its own Web3Signer client, as a
    /// `POST /eth/v1/remotekeys` import does, so a key whose admit rolls back
    /// is on no signer.
    pub async fn refresh_once(&mut self) -> RefreshCount {
        let listed = match fetch_public_keys(&self.config).await {
            Ok(listed) => listed,
            Err(e) => {
                warn!(
                    url = %self.url,
                    error = %e,
                    "Failed to list the keys of the Web3Signer; the next refresh tries again"
                );
                return RefreshCount::default();
            }
        };

        let mut seen = HashSet::new();
        let mut new_keys = Vec::new();
        for bytes in listed.iter().filter_map(|entry| parse_listed_pubkey(entry)) {
            if !seen.insert(bytes)
                || self.composite_signer.has_any_backend(&bytes)
                || self.keys.was_removed(&bytes)
            {
                continue;
            }
            match self.denylist.try_contains(&bytes) {
                Some(false) => {}
                Some(true) => {
                    self.report_once(bytes, "Skipping denylisted Web3Signer remote pubkey");
                    continue;
                }
                // A file write holds the denylist; ask again at the next refresh.
                None => continue,
            }
            match PublicKey::from_bytes(&bytes) {
                Ok(public_key) => new_keys.push(public_key),
                Err(_) => self.report_once(
                    bytes,
                    "Web3Signer remote pubkey is not a valid BLS key; not loaded",
                ),
            }
        }
        self.reported.retain(|bytes| seen.contains(bytes));
        let candidates = new_keys.len();
        if candidates == 0 {
            return RefreshCount::default();
        }

        let config = self.config.clone();
        let admissions = Arc::clone(&self.admissions);
        let keys = Arc::clone(&self.keys);
        let cancel = self.cancel.clone();
        let admitted = tokio::task::spawn_blocking(move || {
            let mut admitted = 0;
            for public_key in new_keys {
                // Next to the side effect: a shutdown stops the batch here.
                if cancel.is_cancelled() {
                    break;
                }
                if admit_one(&admissions, &config, public_key, &keys) {
                    admitted += 1;
                }
            }
            admitted
        })
        .await
        .unwrap_or_else(|e| {
            warn!(error = %e, "Web3Signer key admission task failed");
            0
        });
        if admitted > 0 {
            info!(url = %self.url, admitted, "Loaded new keys of the Web3Signer");
        }
        RefreshCount { candidates, admitted }
    }

    /// Refresh every `interval`, the first time one `interval` after the
    /// start, until `cancel` fires.
    pub async fn run(mut self, interval: Duration, cancel: CancellationToken) {
        self.cancel = cancel.clone();
        while wait_for_refresh(interval, &cancel).await {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                _ = self.refresh_once() => {}
            }
        }
    }

    fn report_once(&mut self, bytes: [u8; 48], message: &str) {
        if self.reported.insert(bytes) {
            warn!(
                pubkey = %TruncatedPubkey::new(&format!("0x{}", hex::encode(bytes))),
                "{message}"
            );
        }
    }
}

/// Wait `interval`. Returns `false` when `cancel` fires first.
async fn wait_for_refresh(interval: Duration, cancel: &CancellationToken) -> bool {
    tokio::select! {
        biased;
        () = cancel.cancelled() => false,
        () = tokio::time::sleep(interval) => true,
    }
}

/// Admit one key with its own Web3Signer client. Returns whether it was
/// admitted.
fn admit_one(
    admissions: &KeyAdmissionService,
    config: &RemoteSignerConfig,
    public_key: PublicKey,
    keys: &Web3SignerKeys,
) -> bool {
    let pubkey = public_key.to_bytes();
    let signer = match RemoteSigner::new(config.clone(), vec![pubkey]) {
        Ok(signer) => Arc::new(signer),
        Err(e) => {
            warn!(error = %e, "Failed to configure the Web3Signer client");
            return false;
        }
    };
    match admissions.admit_web3signer_key(public_key, signer, keys) {
        Ok(AdmissionOutcome::Admitted { .. }) => true,
        Ok(_) => false,
        Err(e) => {
            warn!(
                pubkey = %TruncatedPubkey::new(&format!("0x{}", hex::encode(pubkey))),
                error = %e,
                "Web3Signer key was not admitted; the next refresh tries again"
            );
            false
        }
    }
}

/// Start the Web3Signer key refresh when `keymanager.remote_signer_url` is
/// set. Returns whether a task was registered.
pub(crate) fn spawn_web3signer_key_refresh(
    config: &Config,
    composite_signer: Arc<CompositeSigner>,
    denylist: Arc<DeletionDenylist>,
    admissions: Arc<KeyAdmissionService>,
    keys: Arc<Web3SignerKeys>,
    executor: &TaskExecutor,
) -> bool {
    let Some(url) = config.keymanager.remote_signer_url.as_deref() else {
        return false;
    };
    let refresh = Web3SignerKeyRefresh::new(url, composite_signer, denylist, admissions, keys);
    // detached: Web3SignerKeyRefresh::run; each refresh logs its own result.
    executor.spawn(
        "web3signer_key_refresh",
        ShutdownTier::Background,
        refresh.run(WEB3SIGNER_KEY_REFRESH_INTERVAL, executor.token()),
    );
    info!(
        url = %log_url(url),
        interval_secs = WEB3SIGNER_KEY_REFRESH_INTERVAL.as_secs(),
        "Web3Signer key refresh task started"
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashMap;

    use crypto::{KeyManager, LocalSigner, SecretKey, Signer};
    use doppelganger::{ForwardWindowMachine, ForwardWindowStatus, MonotonicEpochClock};
    use slashing::SlashingDb;
    use tempfile::TempDir;
    use tokio::sync::watch;
    use validator_store::ValidatorStore;

    use crate::key_admission::AdmissionError;
    use crate::orchestrator::PubkeyMap;
    use crate::quiesce::TrackedKeys;

    fn key() -> [u8; 48] {
        SecretKey::generate().public_key().to_bytes()
    }

    fn hex_key(pk: &[u8; 48]) -> String {
        format!("0x{}", hex::encode(pk))
    }

    /// The chain of the harness machine and slashing database.
    const GVR: [u8; 32] = [0xab; 32];

    struct Harness {
        composite: Arc<CompositeSigner>,
        pubkey_map: PubkeyMap,
        validator_store: Arc<ValidatorStore>,
        denylist: Arc<DeletionDenylist>,
        machine: Arc<ForwardWindowMachine>,
        slashing_db: Arc<SlashingDb>,
        admissions: Arc<KeyAdmissionService>,
        keys: Arc<Web3SignerKeys>,
        key_gen_rx: watch::Receiver<u64>,
        _dir: TempDir,
    }

    impl Harness {
        fn new() -> Self {
            let dir = TempDir::new().expect("dir");
            let path = dir.path().join("validators.toml");
            std::fs::write(
                &path,
                "[defaults]\nfee_recipient = \"0x0000000000000000000000000000000000000001\"\ngas_limit = 30000000\n",
            )
            .expect("seed validators file");
            Self::with_store(dir, ValidatorStore::load_from_config(&path).expect("load"))
        }

        fn with_store(dir: TempDir, validator_store: ValidatorStore) -> Self {
            let denylist =
                Arc::new(DeletionDenylist::empty_at(dir.path().join(".rvc.deleted_keys")));
            let pubkey_map: PubkeyMap = Arc::new(parking_lot::RwLock::new(HashMap::new()));
            let (key_gen_tx, key_gen_rx) = watch::channel(0u64);
            let composite = Arc::new(CompositeSigner::new(LocalSigner::new(KeyManager::new())));
            let validator_store = Arc::new(validator_store);
            let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("slashing db"));
            slashing_db.set_genesis_validators_root(&GVR).expect("pin gvr");
            let reader: Arc<dyn slashing::SlashingDbReader> = slashing_db.clone();
            let machine = Arc::new(
                ForwardWindowMachine::new(reader, 2, GVR)
                    .with_window_record(Arc::new(doppelganger::MemoryWindowRecord::default())),
            );
            let admissions = Arc::new(
                KeyAdmissionService::new(
                    Arc::clone(&pubkey_map),
                    key_gen_tx,
                    Arc::clone(&composite),
                    Arc::clone(&validator_store),
                    Arc::clone(&denylist),
                    Some(Arc::clone(&machine)),
                    Arc::new(MonotonicEpochClock::new(0, 12_000)),
                )
                .with_tracked_keys(Arc::new(TrackedKeys::new())),
            );
            Self {
                composite,
                pubkey_map,
                validator_store,
                denylist,
                machine,
                slashing_db,
                admissions,
                keys: Arc::new(Web3SignerKeys::default()),
                key_gen_rx,
                _dir: dir,
            }
        }

        #[allow(unsafe_code)]
        fn refresh(&self, url: &str) -> Web3SignerKeyRefresh {
            // SAFETY: test-only env mutation for the plaintext remote-signer gate.
            unsafe {
                std::env::set_var(remote_signer_client::REMOTE_SIGNER_INSECURE_ENV_VAR, "true");
            }
            Web3SignerKeyRefresh::new(
                url,
                Arc::clone(&self.composite),
                Arc::clone(&self.denylist),
                Arc::clone(&self.admissions),
                Arc::clone(&self.keys),
            )
        }

        /// A key that boot loaded from the Web3Signer.
        fn boot_key(&self, pk: [u8; 48]) {
            self.composite.add_remote_key(pk, self.signer_for(pk));
            self.keys.insert(pk);
        }

        /// An attestation of `pk` one epoch ago in this slashing database:
        /// the boot `register` would skip the window of such a key.
        fn seed_recent_attestation(&self, pk: &[u8; 48]) {
            let epoch = MonotonicEpochClock::new(0, 12_000).current_epoch();
            self.slashing_db
                .check_and_record_attestation(&hex::encode(pk), epoch - 2, epoch - 1, None, &GVR)
                .expect("seed attestation");
        }

        /// (typed remote, read-only, in PubkeyMap, validators row)
        fn published(&self, pk: &[u8; 48]) -> (bool, bool, bool, bool) {
            (
                self.composite.has_typed_remote(pk),
                self.keys.contains(pk),
                self.pubkey_map.read().contains_key(pk),
                self.validator_store.has_validator(pk),
            )
        }

        fn signer_for(&self, pk: [u8; 48]) -> Arc<RemoteSigner> {
            let config = RemoteSignerConfig::new("https://web3signer.example");
            Arc::new(RemoteSigner::new(config, vec![pk]).expect("https signer"))
        }
    }

    /// A Web3Signer mock whose list is `keys`, or a 500 status for `None`.
    async fn web3signer(keys: Option<serde_json::Value>) -> wiremock::MockServer {
        let server = wiremock::MockServer::start().await;
        let response = match keys {
            Some(keys) => wiremock::ResponseTemplate::new(200).set_body_json(keys),
            None => wiremock::ResponseTemplate::new(500),
        };
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/eth2/publicKeys"))
            .respond_with(response)
            .mount(&server)
            .await;
        server
    }

    #[test]
    fn web3signer_keys_keep_load_order_and_drop_a_removal_on_reimport() {
        let (a, b) = (key(), key());
        let keys = Web3SignerKeys::new([a, b, a]);
        assert_eq!(keys.keys(), vec![a, b]);
        assert!(!keys.insert(b), "a key is loaded once");
        keys.remove(&a);
        assert_eq!(keys.keys(), vec![b]);
        assert!(!keys.contains(&a));

        for _ in 0..3 {
            keys.record_removed(a);
            assert!(keys.was_removed(&a));
            keys.clear_removed(&a);
        }
        assert!(!keys.was_removed(&a));
        assert_eq!(keys.removed_len(), 0, "a re-import ends the removal");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refresh_admits_a_key_added_after_boot_with_the_boot_checks() {
        let h = Harness::new();
        let (booted, added) = (key(), key());
        h.boot_key(booted);
        // Recent history and a window record: the boot `register` would mark the key `Safe`. The
        // refresh must use the import path, which never skips the window.
        h.seed_recent_attestation(&added);
        let server = web3signer(Some(serde_json::json!([hex_key(&booted), hex_key(&added)]))).await;
        let mut refresh = h.refresh(&server.uri());
        let before = *h.key_gen_rx.borrow();

        let count = refresh.refresh_once().await;

        assert_eq!(count, RefreshCount { candidates: 1, admitted: 1 }, "only the new key");
        assert_eq!(h.published(&added), (true, true, true, true), "the new key is loaded");
        let public = PublicKey::from_bytes(&added).expect("point");
        assert_eq!(h.machine.status(&public), ForwardWindowStatus::Pending, "forward window");
        assert_eq!(*h.key_gen_rx.borrow(), before + 1, "duty caches see the key");
        assert!(!h.pubkey_map.read().contains_key(&booted), "the boot key is not admitted again");
        assert_eq!(h.keys.keys(), vec![booted, added]);

        assert_eq!(
            refresh.refresh_once().await,
            RefreshCount::default(),
            "the next refresh has no candidate, so it takes no key-set lock"
        );
        assert_eq!(*h.key_gen_rx.borrow(), before + 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refresh_skips_keys_that_must_not_sign_and_reports_each_once() {
        let h = Harness::new();
        let (denied, removed, kept) = (key(), key(), key());
        let local = SecretKey::generate();
        let local_pk = local.public_key().to_bytes();
        h.composite.add_local_key(local);
        h.denylist.insert(&denied).expect("denylist");
        h.keys.record_removed(removed);
        let not_a_point = [0xffu8; 48];
        let listed = serde_json::json!([
            hex_key(&denied),
            hex_key(&removed),
            hex_key(&local_pk),
            hex_key(&not_a_point),
            "0x1234",
            hex_key(&kept),
        ]);
        let server = web3signer(Some(listed)).await;
        let mut refresh = h.refresh(&server.uri());

        assert_eq!(refresh.refresh_once().await.admitted, 1);

        assert!(h.composite.has_typed_remote(&kept));
        for pk in [denied, removed, local_pk, not_a_point] {
            assert!(!h.composite.has_remote_key(&pk), "{} is not loaded", hex_key(&pk));
            assert!(!h.keys.contains(&pk));
        }
        assert_eq!(refresh.reported, HashSet::from([denied, not_a_point]), "each is named once");

        server.reset().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .mount(&server)
            .await;
        assert_eq!(refresh.refresh_once().await, RefreshCount::default());
        assert!(refresh.reported.is_empty(), "keys that left the list leave the report set");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_list_changes_nothing_and_the_next_refresh_tries_again() {
        let h = Harness::new();
        let added = key();
        let server = web3signer(None).await;
        let mut refresh = h.refresh(&server.uri());

        assert_eq!(refresh.refresh_once().await, RefreshCount::default());
        assert_eq!(h.published(&added), (false, false, false, false));

        server.reset().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!([hex_key(&added)])),
            )
            .mount(&server)
            .await;
        assert_eq!(refresh.refresh_once().await.admitted, 1);
        assert_eq!(h.published(&added), (true, true, true, true));
    }

    #[test]
    fn admit_skips_a_key_that_remotekeys_delete_removed() {
        let h = Harness::new();
        let pk = key();
        h.keys.record_removed(pk);
        let public = PublicKey::from_bytes(&pk).expect("point");

        let outcome = h.admissions.admit_web3signer_key(public, h.signer_for(pk), &h.keys);

        assert!(matches!(outcome, Ok(AdmissionOutcome::SkippedRemoved { .. })), "{outcome:?}");
        assert_eq!(h.published(&pk), (false, false, false, false));
    }

    #[test]
    fn admit_of_a_key_that_another_backend_holds_is_already_present() {
        let h = Harness::new();
        let local = SecretKey::generate();
        let public = local.public_key();
        let pk = public.to_bytes();
        h.composite.add_local_key(local);

        let outcome = h.admissions.admit_web3signer_key(public, h.signer_for(pk), &h.keys);

        assert!(matches!(outcome, Ok(AdmissionOutcome::AlreadyPresent { .. })), "{outcome:?}");
        assert!(!h.composite.has_remote_key(&pk));
        assert!(!h.keys.contains(&pk));
    }

    /// A DELETE that denylists the key while the admit runs wins: the admit
    /// takes back each step, the row included.
    #[test]
    fn admit_rolls_back_when_the_denylist_gets_the_key_during_the_admit() {
        let h = Harness::new();
        let pk = key();
        let public = PublicKey::from_bytes(&pk).expect("point");
        let denylist = Arc::clone(&h.denylist);
        h.admissions.pause_once_after_map_insert(move || {
            denylist.insert(&pk).expect("denylist");
        });

        let outcome = h.admissions.admit_web3signer_key(public.clone(), h.signer_for(pk), &h.keys);

        assert!(matches!(outcome, Ok(AdmissionOutcome::SkippedDenylisted { .. })), "{outcome:?}");
        assert_eq!(h.published(&pk), (false, false, false, false));
        assert_eq!(h.machine.status(&public), ForwardWindowStatus::Unmonitored);
    }

    #[test]
    fn admit_rolls_back_when_the_validators_row_write_fails() {
        use std::os::unix::fs::PermissionsExt;

        let h = Harness::new();
        let pk = key();
        let public = PublicKey::from_bytes(&pk).expect("point");
        let set_mode = |mode| {
            let mut perms = std::fs::metadata(h._dir.path()).expect("dir").permissions();
            perms.set_mode(mode);
            std::fs::set_permissions(h._dir.path(), perms).expect("chmod");
        };

        set_mode(0o555);
        let outcome = h.admissions.admit_web3signer_key(public, h.signer_for(pk), &h.keys);
        set_mode(0o755);

        assert!(matches!(outcome, Err(AdmissionError::Persist(_))), "{outcome:?}");
        assert_eq!(h.published(&pk), (false, false, false, false));
    }

    #[tokio::test(start_paused = true)]
    async fn the_refresh_waits_one_interval_and_stops_on_cancel() {
        let interval = Duration::from_secs(384);
        let cancel = CancellationToken::new();

        let early = tokio::time::timeout(
            interval - Duration::from_millis(1),
            wait_for_refresh(interval, &cancel),
        )
        .await;
        assert!(early.is_err(), "no refresh before one interval");
        assert!(wait_for_refresh(interval, &cancel).await, "a refresh at the interval");

        cancel.cancel();
        assert!(!wait_for_refresh(interval, &cancel).await, "cancel ends the wait");
    }

    #[tokio::test]
    async fn spawn_registers_the_refresh_only_when_the_url_is_set() {
        let h = Harness::new();
        let (executor, _rx) = TaskExecutor::for_test(CancellationToken::new());
        let mut config = Config::default();
        let spawn = |config: &Config| {
            spawn_web3signer_key_refresh(
                config,
                Arc::clone(&h.composite),
                Arc::clone(&h.denylist),
                Arc::clone(&h.admissions),
                Arc::clone(&h.keys),
                &executor,
            )
        };

        assert!(!spawn(&config), "no URL, no task");
        assert!(!executor.registered_names().contains(&"web3signer_key_refresh"));

        config.keymanager.remote_signer_url = Some("https://web3signer.example".into());
        assert!(spawn(&config));
        assert!(executor.registered_names().contains(&"web3signer_key_refresh"));
        executor.token().cancel();
    }

    /// #1309 review: a refreshed key gets no doppelganger hold, so a restart
    /// registers it as a boot key, with the boot restart skip. #628: the skip
    /// needs a record that the key completed a window. The running guide says so.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_restart_registers_a_refreshed_key_as_a_boot_key() {
        let h = Harness::new();
        let added = key();
        h.seed_recent_attestation(&added);
        let server = web3signer(Some(serde_json::json!([hex_key(&added)]))).await;

        assert_eq!(h.refresh(&server.uri()).refresh_once().await.admitted, 1);

        let row = h.validator_store.get_config(&added).expect("validators row");
        assert_eq!(row.doppelganger_hold_until, None, "no hold, so no forced window at boot");
        assert!(row.enabled);
        let public = PublicKey::from_bytes(&added).expect("point");
        assert_eq!(h.machine.status(&public), ForwardWindowStatus::Pending, "in this run");
        let reader: Arc<dyn slashing::SlashingDbReader> = h.slashing_db.clone();
        let epoch = MonotonicEpochClock::new(0, 12_000).current_epoch();
        let unrecorded = ForwardWindowMachine::new(Arc::clone(&reader), 2, GVR);
        unrecorded.register(&public, epoch);
        assert_eq!(
            unrecorded.status(&public),
            ForwardWindowStatus::Pending,
            "a restart before the window completes starts a full window"
        );
        let recorded = ForwardWindowMachine::new(reader, 2, GVR)
            .with_window_record(Arc::new(doppelganger::MemoryWindowRecord::default()));
        recorded.register(&public, epoch);
        assert_eq!(
            recorded.status(&public),
            ForwardWindowStatus::Safe,
            "after a completed window, the boot restart skip applies to the key"
        );
    }

    /// #1309 review: a shutdown during the admit batch stops it before the
    /// next key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_shutdown_stops_the_admit_batch_before_the_next_key() {
        let h = Harness::new();
        let (first, second) = (key(), key());
        let server = web3signer(Some(serde_json::json!([hex_key(&first), hex_key(&second)]))).await;
        let mut refresh = h.refresh(&server.uri());
        let cancel = refresh.cancel.clone();
        h.admissions.pause_once_after_map_insert(move || cancel.cancel());

        let count = refresh.refresh_once().await;

        assert_eq!(count, RefreshCount { candidates: 2, admitted: 1 });
        assert_eq!(h.published(&first), (true, true, true, true));
        assert_eq!(h.published(&second), (false, false, false, false), "not admitted");
    }

    /// #1309 review: each key has its own Web3Signer client, so a key whose
    /// admit rolls back is on no signer, also when another key of the same
    /// list is admitted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rolled_back_key_is_on_no_signer() {
        let h = Harness::new();
        let (rolled_back, admitted) = (key(), key());
        let listed = serde_json::json!([hex_key(&rolled_back), hex_key(&admitted)]);
        let server = web3signer(Some(listed)).await;
        let mut refresh = h.refresh(&server.uri());
        let denylist = Arc::clone(&h.denylist);
        h.admissions.pause_once_after_map_insert(move || {
            denylist.insert(&rolled_back).expect("denylist");
        });

        let count = refresh.refresh_once().await;

        assert_eq!(count, RefreshCount { candidates: 2, admitted: 1 });
        assert_eq!(Signer::public_keys(h.composite.as_ref()), vec![admitted]);
    }

    /// #1309 review: a denylist that is busy with a file write is not a
    /// denial. The key gets no warning and the next refresh admits it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_busy_denylist_defers_the_key_with_no_warning() {
        let h = Harness::new();
        let added = key();
        let server = web3signer(Some(serde_json::json!([hex_key(&added)]))).await;
        let mut refresh = h.refresh(&server.uri());

        let busy = h.denylist.hold_busy();
        let during_write = refresh.refresh_once().await;
        drop(busy);

        assert_eq!(during_write, RefreshCount::default(), "left for the next refresh");
        assert!(refresh.reported.is_empty(), "no denylist warning for the key");
        assert_eq!(refresh.refresh_once().await.admitted, 1);
    }

    #[test]
    fn the_refresh_logs_the_url_without_its_credentials() {
        let h = Harness::new();
        let refresh = h.refresh("https://user:hunter2@web3signer.example:9000");

        assert!(!refresh.url.contains("hunter2"), "{}", refresh.url);
        assert!(refresh.url.contains("web3signer.example"), "{}", refresh.url);
    }

    /// A Web3Signer whose list answer takes 60 s, and the receiver that
    /// gets one message for each request.
    async fn slow_web3signer() -> (wiremock::MockServer, std::sync::mpsc::Receiver<()>) {
        struct Slow(parking_lot::Mutex<std::sync::mpsc::Sender<()>>);
        impl wiremock::Respond for Slow {
            fn respond(&self, _: &wiremock::Request) -> wiremock::ResponseTemplate {
                let _ = self.0.lock().send(());
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!([]))
                    .set_delay(Duration::from_secs(60))
            }
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(Slow(parking_lot::Mutex::new(tx)))
            .mount(&server)
            .await;
        (server, rx)
    }

    /// A shutdown during a list request ends `run` at once. It does not wait
    /// for the 12 s timeout of the request.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_stops_during_a_list_request() {
        let h = Harness::new();
        let (server, requests) = slow_web3signer().await;
        let refresh = h.refresh(&server.uri());
        let cancel = CancellationToken::new();
        let task = tokio::spawn(refresh.run(Duration::from_millis(1), cancel.clone()));
        tokio::task::spawn_blocking(move || requests.recv_timeout(Duration::from_secs(10)))
            .await
            .expect("join")
            .expect("the refresh sent its list request");

        cancel.cancel();
        let stopped = tokio::time::timeout(Duration::from_secs(5), task).await;

        assert!(stopped.is_ok(), "run must stop while the list request is in flight");
    }
}
