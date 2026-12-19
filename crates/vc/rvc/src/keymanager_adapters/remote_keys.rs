//! Remote key manager adapter for the Keymanager API.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;

use crypto::{CompositeSigner, PublicKey};
use keymanager_api::traits::{
    DeleteRemoteKeyError, ImportRemoteKeyError, Pubkey, RemoteKeyManager,
};
use remote_signer_client::{RemoteSigner, RemoteSignerConfig};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::key_admission::KeyAdmissionService;
use crate::orchestrator::PubkeyMap;
use crate::quiesce::TrackedKeys;
use crate::web3signer_keys::Web3SignerKeys;

use super::notifier::{pubkey_hex, KeyChangeNotifier};

/// Adapts `CompositeSigner` HTTP remote keys to the Keymanager `RemoteKeyManager` trait.
///
/// # Lock order
///
/// [`TrackedKeys`] → `remote_keys` → one of the composite maps, the
/// forward-window machine or `PubkeyMap`, each taken alone. A DELETE releases
/// `remote_keys` and then, still under [`TrackedKeys`], runs its teardown,
/// which takes the doppelganger `state_lock`. An import's `on_import` reads
/// `remote_keys` under `state_lock`, so `remote_keys` is never held while
/// `state_lock` is taken. The keystore adapter's DELETE uses the same order.
/// The [`Web3SignerKeys`] lock is taken alone, after `tracked_keys`.
/// Import and delete hold `tracked_keys` for the whole section, so the
/// cross-backend duplicate check and the insert cannot interleave with a
/// keystore import or a secret-provider admit, and a DELETE's window cancel
/// cannot land after a re-import's fresh window. DELETE cancels the window
/// before the key leaves `PubkeyMap`, so an admit that sees the key gone
/// registers after that cancel.
///
/// # DELETE of a key that another backend holds
///
/// A DELETE removes only the remote entry. When a local key or a gRPC signer
/// also holds the key, the key keeps its forward window, but it still leaves
/// `PubkeyMap`, so it gets no duties (fail-closed). A keystore DELETE does
/// not do this for a gRPC signer's key: it refuses the DELETE.
pub struct RemoteKeyManagerAdapter {
    composite_signer: Arc<CompositeSigner>,
    /// Keymanager-imported remote keys and their URLs. Changed only while
    /// `tracked_keys` is held.
    remote_keys: Mutex<Vec<(Pubkey, String)>>,
    /// Keys loaded from `--remote-signer-url`, at boot and by the refresh.
    /// They are listed before the imported keys, and DELETE refuses them.
    web3signer: Arc<Web3SignerKeys>,
    /// The listed URL of the `web3signer` keys, without its credentials.
    web3signer_url: String,
    /// The key-set lock shared with the keystore adapter. Used only as a lock:
    /// remote pubkeys are not pushed into it.
    tracked_keys: Arc<TrackedKeys>,
    allowed_hosts: Option<Vec<String>>,
    warned_no_allowlist: AtomicBool,
    /// Shared pubkey map + generation notifier for the orchestrator (RF1-06 / RF1-07).
    notifier: KeyChangeNotifier,
    /// Cancels a deleted key's forward window inside the delete section. An
    /// import takes its key out of the record of completed windows with it.
    window_cancel: Option<Arc<KeyAdmissionService>>,
    /// Runs inside import and delete with both locks held, at
    /// `"before_change"` and at `"after_change"`. Delete also runs it around
    /// the window cancel, at `"before_window_cancel"` and
    /// `"after_window_cancel"`.
    #[cfg(test)]
    section_hook: Mutex<Option<SectionHook>>,
}

impl RemoteKeyManagerAdapter {
    pub fn new(
        composite_signer: Arc<CompositeSigner>,
        allowed_hosts: Option<Vec<String>>,
        pubkey_map: PubkeyMap,
        key_gen_tx: watch::Sender<u64>,
    ) -> Self {
        Self {
            composite_signer,
            remote_keys: Mutex::new(Vec::new()),
            web3signer: Arc::default(),
            web3signer_url: String::new(),
            tracked_keys: Arc::new(TrackedKeys::new()),
            allowed_hosts,
            warned_no_allowlist: AtomicBool::new(false),
            notifier: KeyChangeNotifier::new(pubkey_map, key_gen_tx),
            window_cancel: None,
            #[cfg(test)]
            section_hook: Mutex::new(None),
        }
    }

    /// Share the process-wide key-set lock with the keystore adapter.
    ///
    /// Production passes the same [`TrackedKeys`] as
    /// `KeystoreManagerAdapter::with_tracked_keys`.
    #[must_use]
    pub fn with_tracked_keys(mut self, tracked_keys: Arc<TrackedKeys>) -> Self {
        self.tracked_keys = tracked_keys;
        self
    }

    /// List the keys of `keys`, which rvc loaded from the Web3Signer at `url`
    /// (`--remote-signer-url`), as read-only remote keys.
    ///
    /// They are listed with `readonly: true`, and both DELETE endpoints
    /// refuse them, because the next start loads them again from the
    /// Web3Signer. Boot and the refresh register them on the composite signer
    /// and in `PubkeyMap`, so this adds them to neither. A successful DELETE
    /// of an imported key is recorded in `keys`, so the refresh does not load
    /// that key again in this run.
    #[must_use]
    pub fn with_web3signer_keys(mut self, url: &str, keys: Arc<Web3SignerKeys>) -> Self {
        self.web3signer = keys;
        self.web3signer_url = url.to_string();
        self
    }

    /// Cancel a deleted key's forward window before `tracked_keys` drops,
    /// unless another backend still holds the key.
    ///
    /// Production passes the keystore adapter's [`KeyAdmissionService`], so a
    /// remote DELETE cancels in its section as the keystore DELETE does. With
    /// it, an import is also refused while the record of completed windows can
    /// still name the key, as a keystore import is.
    #[must_use]
    pub fn with_window_cancel(mut self, admissions: Arc<KeyAdmissionService>) -> Self {
        self.window_cancel = Some(admissions);
        self
    }
}

#[cfg(test)]
type SectionHook = Arc<dyn Fn(&'static str) + Send + Sync>;

#[cfg(test)]
impl RemoteKeyManagerAdapter {
    pub(crate) fn tracked_keys(&self) -> &Arc<TrackedKeys> {
        &self.tracked_keys
    }

    pub(crate) fn window_cancel(&self) -> Option<&Arc<KeyAdmissionService>> {
        self.window_cancel.as_ref()
    }

    pub(crate) fn warned_no_allowlist(&self) -> bool {
        self.warned_no_allowlist.load(Ordering::Relaxed)
    }

    pub(crate) fn set_section_hook(&self, hook: SectionHook) {
        *self.section_hook.lock() = Some(hook);
    }

    fn run_section_hook(&self, point: &'static str) {
        let hook = self.section_hook.lock().clone();
        if let Some(hook) = hook {
            hook(point);
        }
    }
}

impl RemoteKeyManager for RemoteKeyManagerAdapter {
    fn list_remote_keys(&self) -> Vec<(Pubkey, String)> {
        let mut listed: Vec<(Pubkey, String)> = self
            .web3signer
            .keys()
            .into_iter()
            .map(|pubkey| (pubkey, self.web3signer_url.clone()))
            .collect();
        listed.extend(self.remote_keys.lock().iter().cloned());
        listed
    }

    fn has_remote_key(&self, pubkey: &Pubkey) -> bool {
        self.web3signer.contains(pubkey)
            || self.remote_keys.lock().iter().any(|(pk, _)| pk == pubkey)
    }

    fn has_grpc_remote_key(&self, pubkey: &Pubkey) -> bool {
        self.composite_signer.has_grpc_remote(pubkey)
    }

    fn is_readonly_remote_key(&self, pubkey: &Pubkey) -> bool {
        self.web3signer.contains(pubkey)
    }

    fn import_remote_key(&self, pubkey: Pubkey, url: String) -> Result<(), ImportRemoteKeyError> {
        let parsed =
            url::Url::parse(&url).map_err(|e| ImportRemoteKeyError::InvalidUrl(e.to_string()))?;

        // The scheme can be a user name or a secret, so the error does not show it.
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(ImportRemoteKeyError::InvalidUrl("must be http:// or https://".into()));
        }

        if let Some(ref allowed) = self.allowed_hosts {
            let host = parsed.host_str().unwrap_or("");
            if !allowed.iter().any(|h| h == host) {
                return Err(ImportRemoteKeyError::HostNotAllowed(host.to_string()));
            }
        }

        let key_set = self.tracked_keys.lock();
        let mut keys = self.remote_keys.lock();
        // A pubkey in any backend, this one included, is a duplicate. The
        // keystore import makes the same check under `tracked_keys`.
        if self.composite_signer.has_any_backend(&pubkey) {
            return Err(ImportRemoteKeyError::Duplicate);
        }

        let config = RemoteSignerConfig::new(url.clone());
        let remote_signer = RemoteSigner::new(config, vec![pubkey])
            .map_err(|e| ImportRemoteKeyError::Backend(e.to_string()))?;

        let public_key = PublicKey::from_bytes(&pubkey).ok();
        if let (Some(admissions), Some(public_key)) = (&self.window_cancel, &public_key) {
            admissions
                .forget_completed_window(public_key)
                .map_err(|_| ImportRemoteKeyError::WindowRecord)?;
        }

        #[cfg(test)]
        self.run_section_hook("before_change");
        self.composite_signer.add_remote_key(pubkey, Arc::new(remote_signer));
        keys.push((pubkey, url));
        self.web3signer.clear_removed(&pubkey);

        // Update shared pubkey_map and notify under the same locks as the
        // registry mutation. Invalid BLS bytes skip the map entry but still
        // advance the generation counter; RF1-07 wires the orchestrator receiver
        // that will clear the duty cache on this notification.
        if let Some(pk) = public_key {
            self.notifier.pubkey_map().write().insert(pubkey, pk);
        }
        self.notifier.notify();
        #[cfg(test)]
        self.run_section_hook("after_change");
        drop(keys);
        drop(key_set);

        // Only an accepted import spends the one-time warning, so a refused
        // import changes no state of this adapter.
        if self.allowed_hosts.is_none() && !self.warned_no_allowlist.swap(true, Ordering::Relaxed) {
            warn!(
                "No remote signer host allowlist configured; all HTTP/HTTPS hosts are accepted. \
                 Consider setting --remote-signer-allowed-hosts for production use"
            );
        }
        info!(pubkey = %pubkey_hex(pubkey), "Imported remote key");
        Ok(())
    }

    fn delete_remote_key(&self, pubkey: &Pubkey) -> Result<bool, DeleteRemoteKeyError> {
        self.delete_remote_key_then(pubkey, &mut |_| {})
    }

    /// Remove the key, then run `teardown` with the result, under `tracked_keys`.
    ///
    /// `remote_keys` is released before `teardown`. See the lock order of
    /// [`RemoteKeyManagerAdapter`].
    fn delete_remote_key_then(
        &self,
        pubkey: &Pubkey,
        teardown: &mut dyn FnMut(&Result<bool, DeleteRemoteKeyError>),
    ) -> Result<bool, DeleteRemoteKeyError> {
        let key_set = self.tracked_keys.lock();
        let result = self.delete_under_key_set(pubkey);
        // Still under `tracked_keys`: an import cannot land between the
        // removal and the teardown.
        teardown(&result);
        drop(key_set);
        result
    }
}

impl RemoteKeyManagerAdapter {
    /// The removal of [`RemoteKeyManager::delete_remote_key_then`]. The caller
    /// holds `tracked_keys`.
    fn delete_under_key_set(&self, pubkey: &Pubkey) -> Result<bool, DeleteRemoteKeyError> {
        if self.web3signer.contains(pubkey) {
            return Err(DeleteRemoteKeyError::ReadOnly);
        }
        let mut keys = self.remote_keys.lock();
        if let Some(pos) = keys.iter().position(|(pk, _)| pk == pubkey) {
            #[cfg(test)]
            self.run_section_hook("before_change");
            keys.remove(pos);
            self.composite_signer.remove_remote_key(pubkey);
            self.web3signer.record_removed(*pubkey);

            // Still under `tracked_keys`, and before K leaves `PubkeyMap`. A
            // key that another backend holds keeps its window. The cancel never
            // removes the force-window file.
            #[cfg(test)]
            self.run_section_hook("before_window_cancel");
            if let Some(admissions) = &self.window_cancel {
                if !self.composite_signer.has_any_backend(pubkey) {
                    admissions.cancel_forward_window(pubkey);
                }
            }
            #[cfg(test)]
            self.run_section_hook("after_window_cancel");
            // Map remove + notify under the same lock as registry mutation (S1).
            // Also when another backend holds K: see "DELETE of a key that
            // another backend holds" on the type.
            self.notifier.remove_and_notify(pubkey);
            #[cfg(test)]
            self.run_section_hook("after_change");
            drop(keys);

            info!(pubkey = %pubkey_hex(pubkey), "Deleted remote key");
            Ok(true)
        } else {
            Ok(false)
        }
    }
}
