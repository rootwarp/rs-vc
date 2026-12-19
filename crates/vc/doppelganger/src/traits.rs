//! Liveness samples and the durable window record that the forward-window
//! doppelganger machine uses.

use eth_types::Epoch;

/// Durable list of the keys that completed a forward window on this host.
///
/// [`crate::ForwardWindowMachine::register`] skips the window at boot only for
/// a key in this list. Pubkeys are lowercase hex without `0x`.
///
/// An implementation fails to the safe side: when it cannot show that a record
/// is valid, [`Self::is_complete`] is `false`. It must not call back into the
/// machine, except through the `completed` argument of [`Self::save`].
pub trait WindowRecord: Send + Sync {
    /// `true` only when a valid record from an earlier process names this key.
    fn is_complete(&self, pubkey_hex: &str) -> bool;

    /// Make the record hold exactly the keys that `completed` returns, as of
    /// `current_epoch`. Call `completed` under the lock that [`Self::forget`]
    /// takes, so a forgotten key cannot come back.
    fn save(&self, current_epoch: Epoch, completed: &dyn Fn() -> Vec<String>);

    /// Remove one key from the record before this returns. `false` when the
    /// removal failed, so a restart can still read the key in the record.
    fn forget(&self, pubkey_hex: &str) -> bool;
}

/// [`crate::ForwardWindowMachine::forget_for_import`] could not take a key out
/// of the [`WindowRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyStaysInWindowRecord;

impl std::fmt::Display for KeyStaysInWindowRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the key cannot leave the record of completed doppelganger windows, so a later start \
             could skip its window; make the record writable or remove it, then import the key again",
        )
    }
}

impl std::error::Error for KeyStaysInWindowRecord {}

/// A [`WindowRecord`] in memory, for tests.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Default)]
pub struct MemoryWindowRecord {
    /// The keys that an earlier process recorded. `None` names each key, so
    /// only the other rules decide the skip.
    pub complete: Option<Vec<String>>,
    /// The last save.
    pub saved: parking_lot::Mutex<Option<(Epoch, Vec<String>)>>,
    /// Each call of [`WindowRecord::forget`].
    pub forgotten: parking_lot::Mutex<Vec<String>>,
    /// Each [`WindowRecord::forget`] fails.
    pub forget_fails: bool,
}

#[cfg(any(test, feature = "test-utils"))]
impl WindowRecord for MemoryWindowRecord {
    fn is_complete(&self, pubkey_hex: &str) -> bool {
        self.complete.as_ref().is_none_or(|keys| keys.iter().any(|key| key == pubkey_hex))
    }

    fn save(&self, current_epoch: Epoch, completed: &dyn Fn() -> Vec<String>) {
        *self.saved.lock() = Some((current_epoch, completed()));
    }

    fn forget(&self, pubkey_hex: &str) -> bool {
        self.forgotten.lock().push(pubkey_hex.to_string());
        !self.forget_fails
    }
}

/// Liveness data for a single validator at a given epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorLivenessData {
    /// The validator identifier used as the state-map key in
    /// [`crate::ForwardWindowMachine`].
    ///
    /// # Pubkey-hex key contract (SEC-001)
    ///
    /// This field MUST contain the lowercase `hex::encode(pubkey.to_bytes())`
    /// for the validator — the same encoding produced by
    /// `ForwardWindowMachine::register`.  It is NOT the beacon node's numeric
    /// validator index.
    ///
    /// Beacon nodes return numeric indices in liveness responses.  The
    /// orchestrator/adapter layer is responsible for translating each numeric
    /// index → pubkey-hex BEFORE constructing `ValidatorLivenessData` and
    /// passing the slice to `observe_liveness`.  Any index that cannot be
    /// translated (unknown pubkey) MUST be omitted, which causes
    /// `observe_liveness` to report that validator as unobserved
    /// (fail-closed).  The production wiring and translation land in
    /// Issue 2.10.
    pub index: String,
    /// Whether the validator was observed as live (attesting or proposing)
    /// during the queried epoch.
    pub is_live: bool,
}
