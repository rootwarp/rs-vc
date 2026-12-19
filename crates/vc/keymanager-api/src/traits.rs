use std::time::Duration;

use async_trait::async_trait;
use thiserror::Error;

use crate::error::ApiError;

pub type Pubkey = [u8; 48];

#[derive(Debug, Error)]
pub enum ImportKeystoreError {
    #[error("duplicate key")]
    Duplicate,
    #[error("decryption failed: {0}")]
    DecryptionFailed(String),
    #[error("invalid keystore: {0}")]
    InvalidKeystore(String),
    /// The keystore `pubkey` field is missing or is not lowercase bare hex.
    ///
    /// The message is a fixed phrase. It names the field and contains no secret.
    #[error("{0}")]
    PubkeyField(&'static str),
    /// The password is longer than the 4096-byte body boot will read.
    ///
    /// The message is a fixed phrase and contains no secret.
    #[error("import password exceeds 4096 bytes")]
    PasswordTooLarge,
    #[error("I/O error: {0}")]
    Io(String),
    /// A DELETE has snapshotted this pubkey and has not finished yet.
    ///
    /// The key is not present. This is not [`Self::Duplicate`].
    #[error("delete in progress")]
    DeleteInProgress,
    /// A later start could skip the doppelganger window of the key. Nothing was
    /// changed.
    #[error("{}", KEY_STAYS_IN_WINDOW_RECORD)]
    WindowRecord,
}

/// The refusal of an import whose key cannot leave the record of completed
/// doppelganger windows. It names no path.
const KEY_STAYS_IN_WINDOW_RECORD: &str = "the key cannot leave the record of completed \
     doppelganger windows, so a later start could skip its window; the log of the validator \
     client names the file; make it writable or remove it, then import the key again";

/// The refusal of a key that rvc loaded from the Web3Signer of
/// `--remote-signer-url`. Both DELETE endpoints use it.
const WEB3SIGNER_KEY_IS_READ_ONLY: &str = "read-only: loaded from the Web3Signer of \
     --remote-signer-url; remove the key from that Web3Signer, or remove the flag, and restart \
     the validator client";

#[derive(Debug, Error)]
pub enum DeleteKeystoreError {
    #[error("I/O error: {0}")]
    Io(String),
    /// The key is not a local key. Nothing was changed.
    #[error("registered as a remote key; delete it through /eth/v1/remotekeys")]
    RemoteKey,
    /// The gRPC remote signer holds the key. The signer has no call that
    /// removes a key, so rvc cannot stop the signer from using it. Nothing
    /// was changed.
    #[error("held by the gRPC remote signer; remove it from the remote signer configuration")]
    GrpcRemoteKey,
    /// The key was loaded from the Web3Signer of `--remote-signer-url`, and
    /// the next start loads it again. Nothing was changed.
    #[error("{}", WEB3SIGNER_KEY_IS_READ_ONLY)]
    ReadOnlyRemoteKey,
    /// The key was loaded after the snapshot of this DELETE, so the export of
    /// this DELETE does not have its history. Nothing was changed.
    #[error("not in the slashing-protection export; not deleted")]
    NotInThisExport,
}

/// Manages BLS keystores: decryption, import, removal, and file operations.
#[async_trait]
pub trait KeystoreManager: Send + Sync {
    fn list_keys(&self) -> Vec<Pubkey>;
    fn has_key(&self, pubkey: &Pubkey) -> bool;
    async fn import_keystore(
        &self,
        keystore_json: &str,
        password: &str,
    ) -> Result<Pubkey, ImportKeystoreError>;
    fn delete_keystore(&self, pubkey: &Pubkey) -> Result<bool, DeleteKeystoreError>;

    /// [`Self::delete_keystore`] for a DELETE request whose membership snapshot is `members`.
    ///
    /// A loaded key that is not in `members` is
    /// [`DeleteKeystoreError::NotInThisExport`]: the export of this
    /// request can be without its history. The snapshot of another request does
    /// not count. The VC adapter decides under the lock of
    /// [`Self::import_keystore`]. The default has no lock.
    fn delete_exported_keystore(
        &self,
        pubkey: &Pubkey,
        members: &[Pubkey],
    ) -> Result<bool, DeleteKeystoreError> {
        if self.has_key(pubkey) && !members.contains(pubkey) {
            return Err(DeleteKeystoreError::NotInThisExport);
        }
        self.delete_keystore(pubkey)
    }

    /// [`Self::delete_exported_keystore`], then `teardown` with its result.
    ///
    /// The VC adapter runs `teardown` before it releases the lock of
    /// [`Self::import_keystore`], so an import cannot land between the removal
    /// and the teardown. `teardown` can take the doppelganger `state_lock`, so
    /// no caller of `state_lock` may wait for that lock. The default has no
    /// lock.
    fn delete_exported_keystore_then(
        &self,
        pubkey: &Pubkey,
        members: &[Pubkey],
        teardown: &mut dyn FnMut(&Result<bool, DeleteKeystoreError>),
    ) -> Result<bool, DeleteKeystoreError> {
        let result = self.delete_exported_keystore(pubkey, members);
        teardown(&result);
        result
    }

    /// Which of `candidates` are members, decided under the same lock as
    /// [`Self::import_keystore`] and [`Self::delete_keystore`] when the
    /// implementor has one.
    ///
    /// The VC adapter also records the in-flight DELETE count for that
    /// snapshot before releasing the lock. [`Self::begin_delete_export`] must
    /// not count those pubkeys again. [`Self::end_delete_export`] drops the
    /// count. The default is a `has_key` filter with no count. A key that
    /// appears after this snapshot must not be removed by a DELETE whose
    /// export omitted it.
    fn membership_for_delete(&self, candidates: &[Pubkey]) -> Vec<Pubkey> {
        let mut members = Vec::new();
        for pubkey in candidates {
            if self.has_key(pubkey) && !members.contains(pubkey) {
                members.push(*pubkey);
            }
        }
        members
    }

    /// Mark the start of a DELETE whose membership snapshot is already counted.
    ///
    /// Must not increment the in-flight count. That count is taken in
    /// [`Self::membership_for_delete`] under the same lock as the scan.
    /// Paired with [`Self::end_delete_export`] for the same pubkeys, which
    /// stays up through export, deletion, drain timeout, and every other
    /// return. Default is a no-op.
    fn begin_delete_export(&self, _members: &[Pubkey]) {}

    /// Drop the in-flight count installed by [`Self::membership_for_delete`]
    /// for `members`.
    ///
    /// DELETE calls it on the thread that drops the count: an async worker, a
    /// blocking thread, or the thread that shuts the runtime down, outside a
    /// runtime. It must not wait for a lock that a blocking call can hold for
    /// a long time, for example the lock that an import holds across its file
    /// writes.
    fn end_delete_export(&self, _members: &[Pubkey]) {}
}

/// Errors from [`SlashingProtection`] trait methods.
///
/// Client exposure is decided by the central mapper in [`crate::error`]:
/// * [`Self::NotFound`] / [`Self::InvalidInterchange`] — safe to surface
/// * [`Self::Backend`] — logged server-side only; clients get a generic message
#[derive(Debug, Error)]
pub enum SlashingProtectionError {
    #[error("not found")]
    NotFound,
    #[error("invalid interchange: {0}")]
    InvalidInterchange(String),
    /// Internal/backend failure. Detail is never echoed to HTTP clients.
    #[error("{0}")]
    Backend(String),
    /// The interchange hold did not fit a free slot window.
    ///
    /// The string is the gate's named `NoFreeWindow` message. It is safe to
    /// surface. For an import, the same payload does not fit again; split
    /// it. For a DELETE export, a retry helps only when the free window is
    /// longer than zero: the read started after the window closed, and the
    /// same request can succeed. When the slot timing leaves no free window,
    /// every retry is refused. The message says which case applies.
    ///
    /// Additive: architecture §3 did not list this variant. No existing
    /// variant changed.
    #[error("{0}")]
    NoFreeWindow(String),
    /// The wait for the single-flight interchange window exceeded its slot
    /// bound. An import and a DELETE export wait on the same window.
    ///
    /// Retryable. `retry_after_secs` is that bound. Additive, same as
    /// [`Self::NoFreeWindow`].
    #[error("interchange import queue exceeded the wait bound; retry after {retry_after_secs}s")]
    ImportQueueFull { retry_after_secs: u64 },
    /// The export has values that an import refuses. No key was removed.
    ///
    /// The string names each such key and the reason. It is safe to surface.
    #[error("{0}")]
    NotImportable(String),
}

/// Interchange blob returned by [`SlashingProtection::export_interchange`].
///
/// `json` is the EIP-3076 document for the requested keys. `with_history` is
/// the subset that had any slashing row or watermark, in request order after
/// canonical dedup. W4-K2 uses it for `not_active`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedInterchange {
    pub json: String,
    pub with_history: Vec<Pubkey>,
}

/// Manages EIP-3076 slashing protection interchange data.
#[async_trait]
pub trait SlashingProtection: Send + Sync {
    async fn import_interchange(
        &self,
        interchange_json: &str,
    ) -> Result<(), SlashingProtectionError>;

    /// Export slashing protection for `pubkeys`.
    ///
    /// All-or-nothing over the requested keys. An empty record stands for a
    /// requested key with neither rows nor watermarks.
    async fn export_interchange(
        &self,
        pubkeys: &[Pubkey],
    ) -> Result<ExportedInterchange, SlashingProtectionError>;
}

/// Manages validator configurations (enable/disable).
///
/// Each method returns the validators-file error. Callers must not treat a
/// failed write as success: a disable stays disabled in memory, and an enable
/// or insert is not published.
pub trait ValidatorManager: Send + Sync {
    fn add_validator(&self, pubkey: Pubkey, enabled: bool) -> Result<(), String>;
    fn remove_validator(&self, pubkey: &Pubkey) -> Result<bool, String>;
    /// Flip the attesting-enabled state of an existing validator.
    ///
    /// No-op `Ok` if `pubkey` is not tracked (e.g. already deleted).
    fn set_validator_enabled(&self, pubkey: &Pubkey, enabled: bool) -> Result<(), String>;

    /// Persist a doppelganger hold that is distinct from an operator disable.
    ///
    /// `Ok(true)` means the caller should arm the enable timer. `Ok(false)`
    /// means the row was already disabled and is not a hold, so the timer
    /// must not start. `until_unix` is the unix-second deadline. The default
    /// records a plain disabled validator for tests that do not model the hold
    /// and reports the timer as armed.
    fn begin_doppelganger_hold(&self, pubkey: Pubkey, until_unix: u64) -> Result<bool, String> {
        let _ = until_unix;
        self.add_validator(pubkey, false)?;
        Ok(true)
    }

    /// Unix-second deadline already stored for `pubkey`, when this manager keeps one.
    ///
    /// `None` tells the enable task to sleep for its configured window. Test
    /// doubles that do not store a deadline keep that behavior. Production
    /// returns the deadline written to the validators file.
    fn armed_hold_unix(&self, pubkey: &Pubkey) -> Option<u64> {
        let _ = pubkey;
        None
    }

    /// Whether `pubkey` is still a doppelganger hold.
    ///
    /// The default is `true` so test doubles that do not model the hold still
    /// re-enable when the window elapses. Production reads the stored deadline.
    fn is_doppelganger_hold(&self, pubkey: &Pubkey) -> bool {
        let _ = pubkey;
        true
    }

    /// Enable `pubkey` only when [`Self::is_doppelganger_hold`] is still set.
    ///
    /// `Ok(false)` leaves the row unchanged. Production re-checks the deadline
    /// under the store lock so a disable cannot be overwritten.
    fn release_doppelganger_hold(&self, pubkey: &Pubkey) -> Result<bool, String> {
        if !self.is_doppelganger_hold(pubkey) {
            return Ok(false);
        }
        self.set_validator_enabled(pubkey, true)?;
        Ok(true)
    }
}

/// Triggers doppelganger detection for newly imported keys.
pub trait DoppelgangerMonitor: Send + Sync {
    fn start_monitoring(&self, pubkey: Pubkey);
    /// Signal that the wall-clock M-12 import window has elapsed (or prune a
    /// time-based pending entry).
    ///
    /// **Must not** tear down forward-window enablement state that still needs
    /// network liveness satisfaction (SEC-2b/2c). Production
    /// `ForwardWindowMachine` adapters treat this as a no-op for machine state;
    /// only [`Self::cancel_monitoring`] (DELETE) removes machine registration.
    fn stop_monitoring(&self, pubkey: &Pubkey);
    /// DELETE / hard-remove path: drop monitoring state so a re-import starts
    /// a fresh window (`ForwardWindowMachine::cancel`). A `Detected` entry stays.
    ///
    /// Default: same as [`Self::stop_monitoring`] (log-only / pending-set
    /// implementors where both mean "prune pending").
    fn cancel_monitoring(&self, pubkey: &Pubkey) {
        self.stop_monitoring(pubkey);
    }
    /// Run `release`, the [`ValidatorManager::release_doppelganger_hold`] call
    /// that ends the import hold of `pubkey`, and return its result.
    ///
    /// A monitor with a liveness window must not let the key sign while
    /// `release` runs. When the hold ended long after that window, the monitor
    /// starts a new window before the key can sign. The default only calls
    /// `release`, for monitors without such a window.
    fn release_hold(
        &self,
        pubkey: &Pubkey,
        release: &dyn Fn() -> Result<bool, String>,
    ) -> Result<bool, String> {
        let _ = pubkey;
        release()
    }
    /// Returns `true` if the doppelganger window for this key has elapsed.
    ///
    /// Keys that are not under active monitoring (e.g. existing keys loaded at
    /// startup) are considered safe and return `true` by default.
    fn is_doppelganger_safe(&self, pubkey: &Pubkey) -> bool;

    /// `true` when this key is `Detected` or the process detection latch is set.
    ///
    /// This is not `!is_doppelganger_safe`. A key that is still `Pending` is
    /// unsafe to sign and must not roll back a wall-clock enable. The default
    /// is `false` so monitors that do not model detection leave the enable write
    /// in place.
    fn signing_closed_by_detection(&self, pubkey: &Pubkey) -> bool {
        let _ = pubkey;
        false
    }

    /// `true` only when this pubkey itself is `Detected`.
    ///
    /// The process latch makes [`Self::signing_closed_by_detection`] true for
    /// every key. This method does not. The enable-task rollback persists
    /// `enabled = false` only for keys this returns true for.
    fn is_detected_key(&self, pubkey: &Pubkey) -> bool {
        let _ = pubkey;
        false
    }
}

/// Errors from remote-key import.
///
/// Client exposure is decided by the central mapper in [`crate::error`]:
/// * [`Self::Duplicate`], [`Self::InvalidUrl`], [`Self::HostNotAllowed`],
///   [`Self::WindowRecord`] — safe
/// * [`Self::Backend`] — logged server-side only
#[derive(Debug, Error)]
pub enum ImportRemoteKeyError {
    #[error("duplicate key")]
    Duplicate,
    #[error("invalid remote signer URL: {0}")]
    InvalidUrl(String),
    #[error("remote signer host '{0}' is not in the allowed hosts list")]
    HostNotAllowed(String),
    /// A later start could skip the doppelganger window of the key. Nothing was
    /// changed.
    #[error("{}", KEY_STAYS_IN_WINDOW_RECORD)]
    WindowRecord,
    /// Internal/backend failure. Detail is never echoed to HTTP clients.
    #[error("{0}")]
    Backend(String),
}

/// Errors from remote-key delete.
#[derive(Debug, Error)]
pub enum DeleteRemoteKeyError {
    #[error("not found")]
    NotFound,
    /// The key was loaded from the Web3Signer of `--remote-signer-url`, at
    /// startup or by the refresh. Nothing was changed.
    #[error("{}", WEB3SIGNER_KEY_IS_READ_ONLY)]
    ReadOnly,
    /// Internal/backend failure. Detail is never echoed to HTTP clients.
    #[error("{0}")]
    Backend(String),
}

/// Manages remote signing keys (Web3Signer).
pub trait RemoteKeyManager: Send + Sync {
    fn list_remote_keys(&self) -> Vec<(Pubkey, String)>;
    fn has_remote_key(&self, pubkey: &Pubkey) -> bool;
    /// Whether the gRPC remote signer holds `pubkey`.
    ///
    /// Such a key is not a remote key of this API, and `DELETE
    /// /eth/v1/keystores` refuses it. The default is `false`, for an
    /// implementor without a gRPC remote signer.
    fn has_grpc_remote_key(&self, pubkey: &Pubkey) -> bool {
        let _ = pubkey;
        false
    }
    fn import_remote_key(&self, pubkey: Pubkey, url: String) -> Result<(), ImportRemoteKeyError>;
    /// Whether `pubkey` is read-only: listed with `readonly: true`, and
    /// refused by [`Self::delete_remote_key`] with
    /// [`DeleteRemoteKeyError::ReadOnly`]. The default has no read-only key.
    fn is_readonly_remote_key(&self, _pubkey: &Pubkey) -> bool {
        false
    }
    fn delete_remote_key(&self, pubkey: &Pubkey) -> Result<bool, DeleteRemoteKeyError>;

    /// [`Self::delete_remote_key`], then `teardown` with its result.
    ///
    /// The VC adapter runs `teardown` before it releases the key-set lock that
    /// imports hold, so an import cannot land between the removal and the
    /// teardown. `teardown` can take the doppelganger `state_lock`, so no
    /// caller of `state_lock` may wait for that lock. The default has no lock.
    fn delete_remote_key_then(
        &self,
        pubkey: &Pubkey,
        teardown: &mut dyn FnMut(&Result<bool, DeleteRemoteKeyError>),
    ) -> Result<bool, DeleteRemoteKeyError> {
        let result = self.delete_remote_key(pubkey);
        teardown(&result);
        result
    }
}

/// Manages per-validator configuration: fee recipient, gas limit, and graffiti.
pub trait ValidatorConfigManager: Send + Sync {
    fn get_fee_recipient(&self, pubkey: &Pubkey) -> Result<[u8; 20], ApiError>;
    fn set_fee_recipient(&self, pubkey: &Pubkey, address: [u8; 20]) -> Result<(), ApiError>;
    fn delete_fee_recipient(&self, pubkey: &Pubkey) -> Result<(), ApiError>;
    fn get_gas_limit(&self, pubkey: &Pubkey) -> Result<u64, ApiError>;
    fn set_gas_limit(&self, pubkey: &Pubkey, limit: u64) -> Result<(), ApiError>;
    fn delete_gas_limit(&self, pubkey: &Pubkey) -> Result<(), ApiError>;
    fn get_graffiti(&self, pubkey: &Pubkey) -> Result<String, ApiError>;
    fn set_graffiti(&self, pubkey: &Pubkey, graffiti: &str) -> Result<(), ApiError>;
    fn delete_graffiti(&self, pubkey: &Pubkey) -> Result<(), ApiError>;
}

/// Manages voluntary exit **signing** for validators.
///
/// # Submit semantics
///
/// `sign_voluntary_exit` only constructs and signs a [`eth_types::SignedVoluntaryExit`].
/// It does **not** broadcast or submit the exit to the beacon chain. Both
/// Keymanager routes that use this trait
/// (`POST /eth/v1/validator/{pubkey}/voluntary_exit` and
/// `POST /rvc/v1/validator/{pubkey}/prepare_exit`) therefore return the signed
/// message for the operator to submit separately; they differ only in log
/// framing, not in submit behavior.
#[async_trait]
pub trait VoluntaryExitManager: Send + Sync {
    /// Sign a voluntary exit for `pubkey` at `epoch` (or current epoch when `None`).
    ///
    /// Returns the signed message only; does not submit it to the beacon chain.
    async fn sign_voluntary_exit(
        &self,
        pubkey: &Pubkey,
        epoch: Option<u64>,
    ) -> Result<eth_types::SignedVoluntaryExit, ApiError>;
}

/// A drain that did not see the per-pubkey signing lock become free.
///
/// Not a success variant. The pubkey stays quiesced; callers must not export
/// or delete it.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum QuiesceError {
    /// `waited` is how long the drain blocked before giving up.
    #[error("signing drain timed out after {waited:?}")]
    DrainTimedOut { waited: Duration },
}

/// Close the under-lock signing gate for one pubkey and drain the slashable lock.
///
/// This trait lives in `rvc-keymanager-api` because that crate is Infra and
/// must not depend on `rvc-signer` (Domain). A direct dependency would fail
/// the G-5b `layer_edges` gate. The VC (`rvc`) implements the trait and calls
/// the signer's per-pubkey drain; keymanager handlers depend only on this trait.
///
/// `Ok` means the pubkey is quiesced, so the enablement gate re-checked under
/// the slashable per-pubkey lock is closed, and that lock was acquired and
/// dropped. It does **not** mean every in-flight non-slashable signature has
/// finished: randao, sync committee, aggregate, and voluntary exit check
/// enablement and then sign without taking that lock. A later DELETE must not
/// treat `Ok` as "all duties are idle".
///
/// [`QuiesceError::DrainTimedOut`] is an error. A timed-out drain leaves the
/// pubkey quiesced and must not be ignored.
#[async_trait]
pub trait SigningQuiesce: Send + Sync {
    /// Quiesce `pubkey` and wait up to `timeout` for the slashable per-pubkey lock.
    ///
    /// `Ok` — the under-lock gate is closed and that lock was acquired and
    /// dropped. Non-slashable duties do not hold the lock, so `Ok` does not
    /// mean they are idle. DELETE must not treat `Ok` as "all duties are idle".
    ///
    /// The pubkey remains quiesced on both `Ok` and [`QuiesceError::DrainTimedOut`].
    async fn quiesce(&self, pubkey: &Pubkey, timeout: Duration) -> Result<(), QuiesceError>;

    /// Close the under-lock gate for `pubkey` and return immediately.
    ///
    /// This is the gate step of [`Self::quiesce`]. It does not wait for the slashable
    /// per-pubkey lock. DELETE calls it for each member on the blocking pool, before
    /// [`Self::drain`], and also when a disable was not persisted, before it returns its
    /// error. Only the re-admission that ends a quiesce opens the gate again.
    fn close(&self, pubkey: &Pubkey);

    /// The drain step of [`Self::quiesce`], after [`Self::close`].
    ///
    /// Waits up to `timeout` for the slashable per-pubkey lock. `Ok` and
    /// [`QuiesceError::DrainTimedOut`] mean the same as for [`Self::quiesce`].
    ///
    /// Default: [`Self::quiesce`], which closes the gate again. An implementor
    /// whose gate close can wait for a lock overrides this, so that a drain
    /// does not close the gate after the DELETE that closed it ended.
    async fn drain(&self, pubkey: &Pubkey, timeout: Duration) -> Result<(), QuiesceError> {
        self.quiesce(pubkey, timeout).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// One loaded key. Counts the calls of `delete_keystore`.
    struct OneKey {
        key: Pubkey,
        deletes: AtomicUsize,
    }

    #[async_trait]
    impl KeystoreManager for OneKey {
        fn list_keys(&self) -> Vec<Pubkey> {
            vec![self.key]
        }

        fn has_key(&self, pubkey: &Pubkey) -> bool {
            *pubkey == self.key
        }

        async fn import_keystore(&self, _: &str, _: &str) -> Result<Pubkey, ImportKeystoreError> {
            Err(ImportKeystoreError::Duplicate)
        }

        fn delete_keystore(&self, pubkey: &Pubkey) -> Result<bool, DeleteKeystoreError> {
            self.deletes.fetch_add(1, Ordering::SeqCst);
            Ok(self.has_key(pubkey))
        }
    }

    #[test]
    fn default_delete_exported_keystore_deletes_only_a_key_of_its_own_export() {
        let keys = OneKey { key: [1; 48], deletes: AtomicUsize::new(0) };

        let refused = keys.delete_exported_keystore(&[1; 48], &[[2; 48]]);
        assert!(matches!(refused, Err(DeleteKeystoreError::NotInThisExport)), "{refused:?}");
        assert_eq!(keys.deletes.load(Ordering::SeqCst), 0, "a refused key is not deleted");

        assert!(!keys.delete_exported_keystore(&[3; 48], &[]).expect("an absent key"));
        assert!(keys.delete_exported_keystore(&[1; 48], &[[1; 48]]).expect("a member"));
        assert_eq!(keys.deletes.load(Ordering::SeqCst), 2);
    }
}
