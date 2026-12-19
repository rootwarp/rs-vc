//! Doppelganger monitor adapters and import-meta re-arm helpers.

use std::sync::Arc;

use crypto::PublicKey;
use doppelganger::{ForwardWindowMachine, SigningEnablement};
use eth_types::Epoch;
use keymanager_api::traits::{DoppelgangerMonitor, Pubkey};
use observability::logging::TruncatedPubkey;
use tracing::{info, warn};

use super::notifier::pubkey_hex;

/// Scan `keystore_dir` for import-meta sidecars and re-arm the doppelganger
/// `gate` for any key whose import timestamp is recent enough that the
/// doppelganger window (`window_secs`) has not yet elapsed.
///
/// Recognizes final `*.import_meta.json` and leftover
/// `*.import_meta.json.removing.*` set-asides from older rename-aside cleanups.
/// A crash that left only the set-aside must still re-arm (fail closed).
///
/// Called once at startup after the doppelganger monitor is created to restore
/// in-memory monitoring state that was lost when the process was restarted.
///
/// # Safety guarantee
/// If the `now - imported_unix < window_secs` check passes, the key is added
/// to the gate's `pending` map with the *current* instant so the residual
/// window is honoured.  This means the gate will still block attestation for
/// the full configured window from the perspective of the restarted process,
/// which is slightly more conservative than replaying the exact residual but
/// is safe.
pub fn scan_and_rearm_gate(
    keystore_dir: &std::path::Path,
    gate: &dyn DoppelgangerMonitor,
    window_secs: u64,
) {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let entries = match std::fs::read_dir(keystore_dir) {
        Ok(e) => e,
        Err(err) => {
            warn!(
                error = %err,
                dir = %keystore_dir.display(),
                "Could not read keystore directory when scanning import-meta sidecars"
            );
            return;
        }
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_owned(),
            None => continue,
        };

        let Some((pubkey_bytes, kind)) = crate::config::import_sidecar_pubkey(&name) else {
            continue;
        };
        // Partials are unfinished for boot register, but they have no durable
        // import timestamp yet; wall-clock re-arm only applies to final and
        // leftover `.removing.*` markers.
        if matches!(kind, crate::config::ImportSidecarKind::Partial) {
            continue;
        }

        // Read the sidecar JSON (leftover `.removing.*` still carries the body).
        let content = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(err) => {
                warn!(
                    error = %err,
                    path = %path.display(),
                    "Failed to read import_meta sidecar; skipping"
                );
                continue;
            }
        };

        let imported_unix: u64 = match serde_json::from_str::<serde_json::Value>(&content)
            .ok()
            .and_then(|v| v["imported_unix_seconds"].as_u64())
        {
            Some(t) => t,
            None => {
                // Leftover set-aside: generation was also embedded in the name.
                if let Some(gen) = name.rsplit(".removing.").next().and_then(|s| s.parse().ok()) {
                    gen
                } else {
                    warn!(
                        path = %path.display(),
                        "import_meta sidecar has unexpected format; skipping"
                    );
                    continue;
                }
            }
        };

        let elapsed = now_unix.saturating_sub(imported_unix);
        if elapsed < window_secs {
            let residual = window_secs - elapsed;
            warn!(
                pubkey = %hex::encode(pubkey_bytes),
                residual_secs = residual,
                "Key was imported {elapsed}s ago; doppelganger window has {residual}s remaining \
                 — re-arming gate after restart"
            );
            gate.start_monitoring(pubkey_bytes);
        }
    }
}

/// Always-safe [`DoppelgangerMonitor`] for the doppelganger opt-out path.
///
/// `is_doppelganger_safe` is always `true`. `cancel_monitoring` inherits the
/// trait default (`stop_monitoring`) — both are log-only.
#[derive(Default)]
pub struct DoppelgangerDisabledMonitor;

impl DoppelgangerDisabledMonitor {
    pub fn new() -> Self {
        Self
    }
}

impl DoppelgangerMonitor for DoppelgangerDisabledMonitor {
    fn start_monitoring(&self, pubkey: Pubkey) {
        info!(pubkey = %pubkey_hex(pubkey), "Doppelganger monitoring requested for new key");
    }

    fn stop_monitoring(&self, pubkey: &Pubkey) {
        info!(pubkey = %pubkey_hex(pubkey), "Doppelganger monitoring stop requested");
    }

    fn is_doppelganger_safe(&self, _pubkey: &Pubkey) -> bool {
        true
    }
}

/// `true` while some key backend holds the pubkey.
pub type BackingPredicate = Arc<dyn Fn(&Pubkey) -> bool + Send + Sync>;

/// [`DoppelgangerMonitor`] that registers keymanager-imported keys with a
/// production [`ForwardWindowMachine`] (SEC-2b).
///
/// | Call | Machine effect |
/// |------|----------------|
/// | `start_monitoring` | [`ForwardWindowMachine::register_for_import`] (always Pending) |
/// | `stop_monitoring` | **no-op** — M-12 wall-clock elapsed must not cancel machine state |
/// | `release_hold` | [`ForwardWindowMachine::release_hold`] — a late end of the import hold starts a new window |
/// | `cancel_monitoring` | [`ForwardWindowMachine::cancel`] — DELETE drops `Pending`/`Safe`; `Detected` stays. Skipped while [`Self::with_backing`] reports the key held |
///
/// Safety is the machine's `SigningEnablement` status (fail-closed for
/// Pending/Detected/Unmonitored).
pub struct ForwardWindowMonitor {
    machine: Arc<ForwardWindowMachine>,
    /// Supplies the current epoch for `register_for_import` (prefer
    /// [`doppelganger::MonotonicEpochClock`] shared with boot registration).
    epoch_provider: Arc<dyn Fn() -> Epoch + Send + Sync>,
    /// `None`: `cancel_monitoring` always cancels.
    backing: Option<BackingPredicate>,
    #[cfg(test)]
    before_cancel: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl ForwardWindowMonitor {
    pub fn new(
        machine: Arc<ForwardWindowMachine>,
        epoch_provider: Arc<dyn Fn() -> Epoch + Send + Sync>,
    ) -> Self {
        Self {
            machine,
            epoch_provider,
            backing: None,
            #[cfg(test)]
            before_cancel: std::sync::Mutex::new(None),
        }
    }

    /// Run `hook` once in the next `cancel_monitoring`, just before the
    /// machine cancel.
    #[cfg(test)]
    pub(crate) fn pause_once_before_cancel(&self, hook: impl FnOnce() + Send + 'static) {
        *self.before_cancel.lock().unwrap_or_else(|poison| poison.into_inner()) =
            Some(Box::new(hook));
    }

    /// Skip `cancel_monitoring` while `backing` reports that a key backend
    /// holds the pubkey, such as a local key that a remote DELETE leaves.
    ///
    /// A DELETE calls `cancel_monitoring` from its teardown, which the key
    /// adapter runs while it holds the `TrackedKeys` that the key admissions
    /// hold. Thus an admission registers before the check or after the cancel.
    /// `cancel_monitoring` does not take that lock: it runs under `state_lock`,
    /// and no `state_lock` holder may wait for `TrackedKeys`.
    #[must_use]
    pub fn with_backing(mut self, backing: BackingPredicate) -> Self {
        self.backing = Some(backing);
        self
    }

    /// Shared handle to the underlying machine (for tests / advanced wiring).
    pub fn machine(&self) -> &Arc<ForwardWindowMachine> {
        &self.machine
    }
}

impl DoppelgangerMonitor for ForwardWindowMonitor {
    fn start_monitoring(&self, pubkey: Pubkey) {
        match PublicKey::from_bytes(&pubkey) {
            Ok(pk) => {
                let epoch = (self.epoch_provider)();
                // Import-strict: no restart safe-skip, no epoch-0 Safe bypass.
                self.machine.register_for_import(&pk, epoch);
                info!(
                    pubkey = %TruncatedPubkey::new(&hex::encode(pubkey)),
                    epoch,
                    "Registered keymanager-imported key with ForwardWindowMachine (SEC-2b)"
                );
            }
            Err(e) => {
                warn!(
                    pubkey = %hex::encode(pubkey),
                    error = %e,
                    "ForwardWindowMonitor: invalid pubkey on start_monitoring; key left unmonitored (fail-closed)"
                );
            }
        }
    }

    fn stop_monitoring(&self, pubkey: &Pubkey) {
        // SEC-2b review Finding 1: M-12 wall-clock elapsed calls stop_monitoring.
        // That must NOT map to machine.cancel (which would drop Pending/Safe →
        // Unmonitored and fight "window done → may sign" once SEC-2c opens).
        // Validator-store enable is handled separately by the import handler.
        info!(
            pubkey = %TruncatedPubkey::new(&hex::encode(pubkey)),
            "ForwardWindowMonitor: stop_monitoring is a no-op for machine state \
             (M-12 wall-clock ≠ forward-window cancel; use cancel_monitoring on DELETE)"
        );
    }

    fn release_hold(
        &self,
        pubkey: &Pubkey,
        release: &dyn Fn() -> Result<bool, String>,
    ) -> Result<bool, String> {
        match PublicKey::from_bytes(pubkey) {
            Ok(pk) => self.machine.release_hold(&pk, &*self.epoch_provider, release),
            // The machine holds no such key, so the signing gate stays closed.
            Err(_) => release(),
        }
    }

    fn cancel_monitoring(&self, pubkey: &Pubkey) {
        // The DELETE teardown holds the key set, then the KM-2 state lock.
        // The machine comes last, as in an admission.
        if self.backing.as_ref().is_some_and(|held| held(pubkey)) {
            info!(
                pubkey = %TruncatedPubkey::new(&hex::encode(pubkey)),
                "ForwardWindowMonitor: cancel skipped; a key backend still holds this key"
            );
            return;
        }
        match PublicKey::from_bytes(pubkey) {
            Ok(pk) => {
                #[cfg(test)]
                {
                    let hook = self
                        .before_cancel
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .take();
                    if let Some(hook) = hook {
                        hook();
                    }
                }
                self.machine.cancel(&pk);
                info!(
                    pubkey = %TruncatedPubkey::new(&hex::encode(pubkey)),
                    "Cancelled ForwardWindowMachine monitoring for deleted key"
                );
            }
            Err(e) => {
                warn!(
                    pubkey = %hex::encode(pubkey),
                    error = %e,
                    "ForwardWindowMonitor: invalid pubkey on cancel_monitoring"
                );
            }
        }
    }

    fn is_doppelganger_safe(&self, pubkey: &Pubkey) -> bool {
        match PublicKey::from_bytes(pubkey) {
            Ok(pk) => self.machine.is_signing_enabled(&pk),
            // Invalid encoding → fail closed.
            Err(_) => false,
        }
    }

    fn signing_closed_by_detection(&self, pubkey: &Pubkey) -> bool {
        match PublicKey::from_bytes(pubkey) {
            Ok(pk) => self.machine.signing_closed_by_detection(&pk),
            // Invalid encoding → treat as closed so an enable write is rolled back.
            Err(_) => true,
        }
    }

    fn is_detected_key(&self, pubkey: &Pubkey) -> bool {
        match PublicKey::from_bytes(pubkey) {
            Ok(pk) => self.machine.is_detected(&pk),
            Err(_) => false,
        }
    }
}
