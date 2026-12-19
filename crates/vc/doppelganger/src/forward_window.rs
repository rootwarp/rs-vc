//! Remaining-epoch doppelganger state machine.
//!
//! A validator stays withheld until `monitoring_epochs + 1` closed, fully
//! observed not-live epochs have been counted. A closed epoch is the previous
//! one, and only an answer taken at slot >= [`CLOSED_EPOCH_SLOT`] of the
//! following epoch decrements. A live answer at any epoch at or after
//! `next_check_epoch` moves the validator to `Detected`, which permanently
//! denies signing. Time passing without those answers does not open the gate.
//!
//! [`ForwardWindowMachine::apply_liveness_tick`] takes every epoch fetched for
//! one slot and applies them under one lock. Any live answer at or after
//! `next_check_epoch` is `Detected` before a decrement. The decrement that
//! would reach zero does not run when the current epoch failed or omitted the
//! key. [`ForwardWindowMachine::apply_liveness_tick_checked`] also reads the
//! epoch under that lock. A moved epoch skips every not-live decrement.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use eth_types::{Epoch, Root};

use crate::enablement::SigningEnablement;
use crate::marker_file::{self, MarkerFile};
use crate::restart_skip::should_skip_restart_monitoring;
use crate::state::{ForwardWindowStatus, PendingKey, ValidatorState};
use crate::traits::{KeyStaysInWindowRecord, ValidatorLivenessData, WindowRecord};
use crate::window_clock::{ClockReading, WindowAge};
use crate::CLOSED_EPOCH_SLOT;

/// One epoch's liveness answer, collected before the machine changes state.
///
/// `samples == None` is a failed query. `Some` is the translated pubkey-hex
/// samples from a successful query. An empty vec named no validator.
#[derive(Debug, Clone)]
pub struct EpochLiveness {
    pub epoch: Epoch,
    pub samples: Option<Vec<ValidatorLivenessData>>,
}

fn path_blocks_skip(path: &std::path::Path) -> bool {
    !matches!(marker_file::read_marker_file(path), MarkerFile::Absent)
}

/// Directory that holds `path`. A bare file name is in `.`.
fn parent_dir(path: &std::path::Path) -> &std::path::Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => std::path::Path::new("."),
    }
}

/// Open the directory that holds `path` and fsync it.
fn sync_parent_dir(path: &std::path::Path) -> std::io::Result<()> {
    let dir = std::fs::File::open(parent_dir(path))?;
    #[cfg(test)]
    let dir = tests::DIR_HANDLE_SWAP.with(std::cell::RefCell::take).unwrap_or(dir);
    dir.sync_all()
}

/// Any `is_live = true` for a pubkey wins. Order does not matter.
fn or_fold_samples(samples: &[ValidatorLivenessData]) -> HashMap<&str, bool> {
    let mut response: HashMap<&str, bool> = HashMap::with_capacity(samples.len());
    for sample in samples {
        response
            .entry(sample.index.as_str())
            .and_modify(|live| *live |= sample.is_live)
            .or_insert(sample.is_live);
    }
    response
}

/// Invoked under the states lock when the latch is first stored.
type LatchHook = Arc<dyn Fn() + Send + Sync>;

/// Invoked under the states lock with the `is_signing_enabled` decision.
type AdmissionHook = Arc<dyn Fn(bool) + Send + Sync>;

/// Reads the clocks that measure the age of a completed window. `None` when a
/// clock cannot be read.
type WindowClock = Arc<dyn Fn() -> Option<ClockReading> + Send + Sync>;

/// Per-key status and the process-wide detection latch.
///
/// Both live under [`ForwardWindowMachine`]'s states mutex. The latch is set in
/// the same critical section as the first [`ValidatorState::Detected`] write
/// and is never cleared.
struct MachineStates {
    by_pubkey: HashMap<String, ValidatorState>,
    detected_latch: bool,
    /// Set with the latch. `register` does not Safe-skip while this is set.
    window_skip_blocked: bool,
    /// Pubkeys that [`ForwardWindowMachine::register`] charged to the
    /// force-window file.
    ///
    /// The file is one record for that whole set. A cancel drops a key from
    /// the set. The file is removed only when a window completes while the set
    /// is empty.
    force_window_keys: HashSet<String>,
    /// `true` after at least one key was charged to the force-window file.
    force_window_owed: bool,
    /// Pubkeys that are `Safe` because a full window completed: in this
    /// process, or in an earlier one that the [`WindowRecord`] names. A key
    /// that is `Safe` by the epoch-0 bypass is not in the set. A key that
    /// [`ForwardWindowMachine::save_completed_windows`] found without the right
    /// to sign leaves it.
    window_complete: HashSet<String>,
    /// When the window of a key completed in this process. A key that is `Safe`
    /// without a window in this process has no entry. A window whose end the
    /// clock could not give has none either.
    window_completed_at: HashMap<String, ClockReading>,
    /// How many [`ForwardWindowMachine::release_hold`] calls run for a key.
    /// While one runs, the key cannot sign and no save records its window.
    releasing_hold: HashMap<String, usize>,
}

impl MachineStates {
    fn new() -> Self {
        Self {
            by_pubkey: HashMap::new(),
            detected_latch: false,
            window_skip_blocked: false,
            force_window_keys: HashSet::new(),
            force_window_owed: false,
            window_complete: HashSet::new(),
            window_completed_at: HashMap::new(),
            releasing_hold: HashMap::new(),
        }
    }
}

/// Forward-window doppelganger state machine.
///
/// Thread-safe via an internal `parking_lot::Mutex`.
pub struct ForwardWindowMachine {
    states: parking_lot::Mutex<MachineStates>,
    monitoring_epochs: u64,
    slashing_reader: Arc<dyn slashing::SlashingDbReader>,
    gvr: Root,
    /// Epoch 0 marks keys Safe only after genesis times agreed across BNs.
    genesis_confirmed: bool,
    /// Detection-marker path. Absent is the only status that allows a skip.
    /// A symlink, a directory, or an unreadable path blocks the skip.
    marker_path: Option<PathBuf>,
    /// One-shot file from `clear-detection`. Blocks skip while it is present.
    /// See [`Self::with_force_window_path`] for when this process deletes it.
    force_window_path: Option<PathBuf>,
    /// Durable list of the keys that completed a window. `None`: `register`
    /// never skips on slashing history.
    window_record: Option<Arc<dyn WindowRecord>>,
    /// Set only after a detection write and its fsync returned `Ok` in this
    /// process. A rename also requires the directory fsync. Never inferred
    /// from a later read. The next process still reads the files at boot.
    detection_persisted: AtomicBool,
    /// [`ClockReading::now`], except in a test.
    window_clock: WindowClock,
    /// Called under the states lock when the latch is stored. Must not re-enter
    /// the machine or block. Test builds only.
    #[cfg(any(test, feature = "test-utils"))]
    latch_hook: parking_lot::Mutex<Option<LatchHook>>,
    /// Called under the states lock at the end of `is_signing_enabled`, with the
    /// decision. Must not re-enter the machine or block. Test builds only.
    #[cfg(any(test, feature = "test-utils"))]
    admission_hook: parking_lot::Mutex<Option<AdmissionHook>>,
}

impl ForwardWindowMachine {
    /// Create a new machine.
    ///
    /// # Panics
    ///
    /// Panics if `monitoring_epochs` is zero.
    pub fn new(
        slashing_reader: Arc<dyn slashing::SlashingDbReader>,
        monitoring_epochs: u64,
        gvr: Root,
    ) -> Self {
        assert!(monitoring_epochs >= 1, "monitoring_epochs must be >= 1");
        Self {
            states: parking_lot::Mutex::new(MachineStates::new()),
            monitoring_epochs,
            slashing_reader,
            gvr,
            genesis_confirmed: false,
            marker_path: None,
            force_window_path: None,
            window_record: None,
            detection_persisted: AtomicBool::new(false),
            window_clock: Arc::new(ClockReading::now),
            #[cfg(any(test, feature = "test-utils"))]
            latch_hook: parking_lot::Mutex::new(None),
            #[cfg(any(test, feature = "test-utils"))]
            admission_hook: parking_lot::Mutex::new(None),
        }
    }

    /// Record that a detection write, its file fsync, and any directory fsync returned `Ok`.
    pub fn mark_detection_persisted(&self) {
        self.detection_persisted.store(true, Ordering::SeqCst);
    }

    /// `true` only after [`Self::mark_detection_persisted`].
    pub fn detection_persisted(&self) -> bool {
        self.detection_persisted.load(Ordering::SeqCst)
    }

    /// Install the hook invoked under the states lock when the latch is first stored.
    ///
    /// The hook must not call back into this machine and must not block: it runs
    /// while the states mutex is held. `None` clears it.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_detected_latch_hook(&self, hook: Option<LatchHook>) {
        *self.latch_hook.lock() = hook;
    }

    /// Install the hook invoked under the states lock after each signing decision.
    ///
    /// The argument is the value `is_signing_enabled` is about to return. The
    /// hook must not call back into this machine and must not block.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_admission_hook(&self, hook: Option<AdmissionHook>) {
        *self.admission_hook.lock() = hook;
    }

    fn latch_hook_snapshot(&self) -> Option<LatchHook> {
        #[cfg(any(test, feature = "test-utils"))]
        {
            self.latch_hook.lock().clone()
        }
        #[cfg(not(any(test, feature = "test-utils")))]
        {
            None
        }
    }

    fn admission_hook_snapshot(&self) -> Option<AdmissionHook> {
        #[cfg(any(test, feature = "test-utils"))]
        {
            self.admission_hook.lock().clone()
        }
        #[cfg(not(any(test, feature = "test-utils")))]
        {
            None
        }
    }

    fn fire_latch_hook(hook: &Option<LatchHook>) {
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Whether the process-wide detection latch is set.
    pub fn detected_latch(&self) -> bool {
        self.states.lock().detected_latch
    }

    /// Pubkey hexes currently `Detected`, sorted.
    pub fn detected_hexes(&self) -> Vec<String> {
        let states = self.states.lock();
        let mut hexes: Vec<String> = states
            .by_pubkey
            .iter()
            .filter(|(_, state)| matches!(state, ValidatorState::Detected))
            .map(|(hex, _)| hex.clone())
            .collect();
        hexes.sort();
        hexes
    }

    /// `true` when `pubkey` is `Detected` or the process latch is set.
    ///
    /// Distinct from [`SigningEnablement::is_signing_enabled`]: a `Pending` key
    /// is also unable to sign, and that is not detection.
    pub fn signing_closed_by_detection(&self, pubkey: &crypto::PublicKey) -> bool {
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let states = self.states.lock();
        states.detected_latch
            || matches!(states.by_pubkey.get(&pubkey_hex), Some(ValidatorState::Detected))
    }

    /// Remember where the detection marker lives. `register` will not skip the
    /// window unless that path is absent. A symlink is not absent.
    pub fn with_detection_marker_path(mut self, path: PathBuf) -> Self {
        self.marker_path = Some(path);
        self
    }

    /// Remember the one-shot force-window file. `register` will not skip while
    /// it is present.
    ///
    /// [`Self::register`] charges each key that it registers while the file is
    /// present. [`Self::register_for_import`] charges no key. The file is
    /// deleted only when all of these are true:
    /// - a window completes;
    /// - at least one key was charged to the file;
    /// - every key charged to it finished its window or was cancelled;
    /// - the latch is clear.
    ///
    /// Any completed window counts, also the window of an uncharged import.
    /// Thus, after a cancel empties the charged set, an import can complete
    /// the window that deletes the file while another import is still
    /// `Pending`. A completed window is longer than the restart-skip recency
    /// bound, so the history of that import from before the clear cannot
    /// cause a skip at the next boot. [`Self::cancel`] never deletes the file.
    pub fn with_force_window_path(mut self, path: PathBuf) -> Self {
        self.force_window_path = Some(path);
        self
    }

    /// Use `record` as the durable list of the keys that completed a window.
    ///
    /// Without it, [`Self::register`] never skips on slashing history.
    #[must_use]
    pub fn with_window_record(mut self, record: Arc<dyn WindowRecord>) -> Self {
        self.window_record = Some(record);
        self
    }

    /// Measure the age of a completed window with `clock`. `None` is a failed
    /// read.
    ///
    /// `clock` runs under the states lock. It must not call back into this
    /// machine and must not block.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn with_window_clock(
        mut self,
        clock: Arc<dyn Fn() -> Option<ClockReading> + Send + Sync>,
    ) -> Self {
        self.window_clock = clock;
        self
    }

    /// Save the keys that completed a window to the [`WindowRecord`], with
    /// `current_epoch` as the last epoch in which this process had the right to
    /// sign for them.
    ///
    /// `may_sign` gets a lowercase pubkey hex. A key for which it returns
    /// `false` leaves the record, and it stays out for the rest of this
    /// process, also when `may_sign` changes. Another client can sign for such
    /// a key, and the machine does not look for that after the window.
    ///
    /// The record can write and fsync a file, so do not call this on a runtime
    /// worker.
    pub fn save_completed_windows(&self, current_epoch: Epoch, may_sign: &dyn Fn(&str) -> bool) {
        if let Some(record) = &self.window_record {
            record.save(current_epoch, &|| self.completed_windows(may_sign));
        }
    }

    /// Pubkey hexes of the completed windows, sorted. This drops each key that
    /// `may_sign` refuses. It does not call `may_sign` under the states lock.
    /// A key whose hold is being released stays out until its age was checked.
    fn completed_windows(&self, may_sign: &dyn Fn(&str) -> bool) -> Vec<String> {
        let complete: Vec<String> = {
            let states = self.states.lock();
            let releasing = &states.releasing_hold;
            let complete = states.window_complete.iter();
            complete.filter(|pubkey_hex| !releasing.contains_key(*pubkey_hex)).cloned().collect()
        };
        let (mut kept, refused): (Vec<String>, Vec<String>) =
            complete.into_iter().partition(|pubkey_hex| may_sign(pubkey_hex));
        if !refused.is_empty() {
            let mut states = self.states.lock();
            for pubkey_hex in &refused {
                states.window_complete.remove(pubkey_hex);
            }
        }
        kept.sort();
        kept
    }

    /// `true` when this pubkey's own status is [`ValidatorState::Detected`].
    ///
    /// The process latch is not included. Signing refusal uses
    /// [`Self::signing_closed_by_detection`].
    pub fn is_detected(&self, pubkey: &crypto::PublicKey) -> bool {
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let states = self.states.lock();
        matches!(states.by_pubkey.get(&pubkey_hex), Some(ValidatorState::Detected))
    }

    fn marker_blocks_skip(&self) -> bool {
        self.marker_path.as_deref().is_some_and(path_blocks_skip)
            || self.force_window_path.as_deref().is_some_and(path_blocks_skip)
    }

    /// Delete the force-window file. Only a completed window calls this, and
    /// only when at least one key was charged to the file, the forced set is
    /// empty, and the latch is clear. [`Self::cancel`] never calls it.
    ///
    /// A failed delete leaves the file, so the next boot still withholds skip.
    /// A failed sync of the directory after the delete is logged. A crash can
    /// then bring the file back, which costs one more forced window.
    ///
    /// The caller decides under the states lock and calls this after it
    /// releases the lock. Only boot registers charged keys, so no `register`
    /// can run between the decision and the delete.
    fn consume_force_window(&self) {
        let Some(path) = &self.force_window_path else {
            return;
        };
        match std::fs::remove_file(path) {
            Ok(()) => {
                if let Err(err) = sync_parent_dir(path) {
                    tracing::warn!(
                        error = %err,
                        path = %path.display(),
                        "failed to sync the directory of the doppelganger force-window file; \
                         a crash can restore the file and force one more window"
                    );
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::error!(
                    error = %err,
                    path = %path.display(),
                    "failed to remove the doppelganger force-window file"
                );
            }
        }
    }

    fn insert_pending(
        states: &mut MachineStates,
        pubkey_hex: String,
        current_epoch: Epoch,
        remaining: u64,
    ) {
        states.by_pubkey.insert(
            pubkey_hex,
            ValidatorState::Pending { next_check_epoch: current_epoch, remaining },
        );
    }

    /// Allow the epoch-0 Safe bypass. Production sets this only for a named
    /// network whose responding beacon nodes matched the preset genesis.
    /// Custom stays closed: those nodes also choose the slot duration.
    pub fn with_confirmed_genesis(mut self) -> Self {
        self.genesis_confirmed = true;
        self
    }

    fn initial_remaining(&self) -> u64 {
        self.monitoring_epochs.saturating_add(1)
    }

    /// Register a validator for monitoring, starting at `current_epoch`.
    ///
    /// IDEMPOTENT: calling twice for the same pubkey does NOT reset state.  A
    /// validator that is already `Pending`, `Safe`, or `Detected` is left
    /// unchanged.
    ///
    /// `next_check_epoch` is `current_epoch`, so the registration epoch itself
    /// counts once it is closed. `remaining` starts at `monitoring_epochs + 1`.
    ///
    /// Restart-aware safe-skip (Layer 4): if `last_signed_attestation` returns a
    /// target epoch that is RECENT (within the monitoring window), and the
    /// [`WindowRecord`] shows that this key completed a window, the validator
    /// transitions straight to `Safe` without waiting for the full window.
    /// A stale attestation (outside the window) does NOT trigger the skip, and
    /// recent history without that record does not either: an interchange
    /// import can write such history for a key that another client signs for.
    /// Uses [`crate::should_skip_restart_monitoring`].
    ///
    /// # Boot only
    ///
    /// Call this only at boot, before the liveness loop starts. It reads the
    /// marker and force-window paths before it takes the states lock, and a
    /// completed window deletes the force-window file after it releases that
    /// lock. A `register` that runs concurrently with a tick can act on a
    /// stale read. Keys added after boot use [`Self::register_for_import`].
    pub fn register(&self, pubkey: &crypto::PublicKey, current_epoch: Epoch) {
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let force_blocks = self.force_window_path.as_deref().is_some_and(path_blocks_skip);
        let marker_blocks = self.marker_blocks_skip();
        // Read before the states lock: `save_completed_windows` takes the
        // record's lock first and the states lock second.
        let window_recorded =
            self.window_record.as_ref().is_some_and(|record| record.is_complete(&pubkey_hex));
        let mut states = self.states.lock();

        // Idempotency guard: any state other than Unmonitored stays as-is.
        if let Some(state) = states.by_pubkey.get(&pubkey_hex) {
            if !matches!(state, ValidatorState::Unmonitored) {
                return;
            }
        }

        // A detection marker, or the in-process latch, closes both the epoch-0
        // bypass and the restart skip. The key stays Pending for a full window.
        if states.window_skip_blocked || marker_blocks {
            states.window_skip_blocked = true;
            if force_blocks {
                states.force_window_keys.insert(pubkey_hex.clone());
                states.force_window_owed = true;
            }
            let remaining = self.initial_remaining();
            Self::insert_pending(&mut states, pubkey_hex, current_epoch, remaining);
            return;
        }

        // Epoch 0 after genesis is the Safe bypass: no slots of this chain have
        // been missed yet. A clock still before genesis also saturates to epoch
        // 0, and that is not a counted epoch — callers must leave
        // `genesis_confirmed` false until [`crate::MonotonicEpochClock::allow_epoch0_bypass`]
        // is true. An inflated slot duration must not set the flag either.
        // This branch stays after the idempotency guard, so a second register
        // does not rewrite Pending, Safe, or Detected.
        if current_epoch == 0 && self.genesis_confirmed {
            tracing::info!(
                pubkey = %observability::logging::TruncatedPubkey::new(&pubkey_hex),
                "doppelganger: pre-genesis (epoch 0) bypass — validator marked Safe without a monitoring window"
            );
            states.by_pubkey.insert(pubkey_hex, ValidatorState::Safe);
            return;
        }

        // Restart-aware safe-skip: only skip if the prior attestation is RECENT
        // and an earlier process completed a window for this key.
        let prior = self.slashing_reader.last_signed_attestation(&pubkey_hex, &self.gvr);
        if should_skip_restart_monitoring(current_epoch, prior, self.monitoring_epochs) {
            if window_recorded {
                states.window_complete.insert(pubkey_hex.clone());
                states.by_pubkey.insert(pubkey_hex, ValidatorState::Safe);
                return;
            }
            tracing::info!(
                pubkey = %observability::logging::TruncatedPubkey::new(&pubkey_hex),
                current_epoch,
                "doppelganger: recent signing history but no valid record of a completed \
                 window; the key runs a full window"
            );
        }

        states.by_pubkey.insert(
            pubkey_hex,
            ValidatorState::Pending {
                next_check_epoch: current_epoch,
                remaining: self.initial_remaining(),
            },
        );
    }

    /// Take `pubkey` out of the [`WindowRecord`] before an import loads the key.
    ///
    /// An import calls this before its first change, and it must not load the
    /// key on an error. The record can then still name the key, so a later
    /// start could skip the window. After a success, the key comes back into
    /// the record only after a window of this process.
    pub fn forget_for_import(
        &self,
        pubkey: &crypto::PublicKey,
    ) -> Result<(), KeyStaysInWindowRecord> {
        if self.forget_window(&hex::encode(pubkey.to_bytes())) {
            Ok(())
        } else {
            Err(KeyStaysInWindowRecord)
        }
    }

    /// Register a **keymanager-imported** (or dynamically discovered) key.
    ///
    /// Unlike [`Self::register`], this path **never** applies:
    /// - epoch-0 pre-genesis Safe bypass
    /// - restart-aware Safe-skip from slashing-DB history
    ///
    /// Both bypasses are unsafe on the import path: a future/`mis-set`
    /// genesis can yield epoch 0, and interchange import can plant recent
    /// attestation history that would Safe-skip before any network liveness
    /// is observed (SEC-2b review Finding 1 / 2). Imported keys always enter
    /// `Pending` until observation counts `monitoring_epochs + 1` closed
    /// not-live epochs (or operator opt-out).
    ///
    /// `next_check_epoch` is `current_epoch + 1`: the import epoch itself
    /// does not count and does not detect.
    ///
    /// Idempotent: existing non-`Unmonitored` state is left unchanged.
    ///
    /// The key is not charged to the force-window file. See
    /// [`Self::with_force_window_path`].
    ///
    /// A new registration removes the key from the [`WindowRecord`] before it
    /// returns. An earlier window says nothing about a key that was away. A
    /// failed removal is only logged here: an import calls
    /// [`Self::forget_for_import`] first, and an unfinished import at boot is
    /// strict again at each start until its window completes.
    pub fn register_for_import(&self, pubkey: &crypto::PublicKey, current_epoch: Epoch) {
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let mut states = self.states.lock();

        if let Some(state) = states.by_pubkey.get(&pubkey_hex) {
            if !matches!(state, ValidatorState::Unmonitored) {
                return;
            }
        }

        let next_check_epoch = current_epoch.saturating_add(1);
        tracing::info!(
            pubkey = %observability::logging::TruncatedPubkey::new(&pubkey_hex),
            current_epoch,
            next_check_epoch,
            "doppelganger: import/register_for_import — forced Pending (no epoch-0 / restart safe-skip)"
        );
        states.by_pubkey.insert(
            pubkey_hex.clone(),
            ValidatorState::Pending { next_check_epoch, remaining: self.initial_remaining() },
        );
        states.window_complete.remove(&pubkey_hex);
        drop(states);
        self.forget_window(&pubkey_hex);
    }

    /// Run `release`, the write that ends the import hold of `pubkey`, and give
    /// the key a new window when the release came too late.
    ///
    /// `release` returns `Ok(true)` when the hold ended. The release is too
    /// late when the key is `Safe` and its window completed more than
    /// [`crate::MAX_HOLD_RELEASE_DELAY`] ago: nothing looked for another client
    /// since then. The time that the computer sleeps counts. An age that cannot
    /// be known is too late, also for a key that is `Safe` without a window in
    /// this process. So is a wall clock that moved further than that limit, or
    /// back. `current_epoch` is read after `release`, and the new window starts
    /// as in [`Self::register_for_import`].
    ///
    /// The key cannot sign from before `release` starts until its age is
    /// checked. Thus the key does not sign between the end of the hold and the
    /// start of the new window, also when `release` takes a long time. `release`
    /// runs without the states lock and can write a file.
    ///
    /// A crash at any step leaves the key held, or without an entry in the
    /// [`WindowRecord`], so the next start gives it a window:
    ///
    /// 1. The key is blocked. From here no save records it.
    /// 2. The key leaves the record. This waits for a save that started before
    ///    step 1. When the removal fails, `release` does not run and the result
    ///    is `Ok(false)`: the hold stays, and the caller tries again.
    /// 3. `release` runs.
    /// 4. The age is checked, and the block ends in the same critical section.
    ///
    /// When the hold did not end, the window does not change.
    pub fn release_hold<E>(
        &self,
        pubkey: &crypto::PublicKey,
        current_epoch: &dyn Fn() -> Epoch,
        release: impl FnOnce() -> Result<bool, E>,
    ) -> Result<bool, E> {
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        *self.states.lock().releasing_hold.entry(pubkey_hex.clone()).or_default() += 1;
        let released = if self.forget_window(&pubkey_hex) {
            release()
        } else {
            tracing::error!(
                pubkey = %observability::logging::TruncatedPubkey::new(&pubkey_hex),
                "doppelganger: the import hold stays, because the key cannot leave the \
                 record of completed windows"
            );
            Ok(false)
        };
        let next_check_epoch = current_epoch().saturating_add(1);

        let mut states = self.states.lock();
        let late_age = if matches!(released, Ok(true)) {
            self.too_long_safe(&states, &pubkey_hex)
        } else {
            None
        };
        if late_age.is_some() {
            let remaining = self.initial_remaining();
            Self::insert_pending(&mut states, pubkey_hex.clone(), next_check_epoch, remaining);
            states.window_complete.remove(&pubkey_hex);
            states.window_completed_at.remove(&pubkey_hex);
        }
        if let Some(running) = states.releasing_hold.get_mut(&pubkey_hex) {
            *running -= 1;
            if *running == 0 {
                states.releasing_hold.remove(&pubkey_hex);
            }
        }
        drop(states);

        if let Some(window_age) = late_age {
            tracing::warn!(
                pubkey = %observability::logging::TruncatedPubkey::new(&pubkey_hex),
                %window_age,
                next_check_epoch,
                "doppelganger: the import hold ended long after the window of the key; \
                 the key runs a new window before it signs"
            );
        }
        released
    }

    /// The age of the window of a `Safe` key, when that age is too long.
    fn too_long_safe(&self, states: &MachineStates, pubkey_hex: &str) -> Option<WindowAge> {
        if !matches!(states.by_pubkey.get(pubkey_hex), Some(ValidatorState::Safe)) {
            return None;
        }
        let completed_at = states.window_completed_at.get(pubkey_hex).copied();
        let age = WindowAge::between(completed_at, (self.window_clock)());
        age.is_too_long().then_some(age)
    }

    /// Remove `pubkey_hex` from the [`WindowRecord`]. The caller holds no
    /// states lock: the record can write a file.
    ///
    /// The caller first removed the key from `window_complete`, or put it in
    /// `releasing_hold`. Thus a save that runs at the same time either leaves the
    /// key out, or finishes before this removal.
    ///
    /// `false` when the record can still name the key.
    fn forget_window(&self, pubkey_hex: &str) -> bool {
        self.window_record.as_ref().is_none_or(|record| record.forget(pubkey_hex))
    }

    /// Snapshot every registered validator's status. Does not open the gate.
    ///
    /// Both arguments are ignored. Safe happens only inside
    /// [`Self::apply_liveness_tick`] or [`Self::apply_liveness_tick_checked`]
    /// when `remaining` hits 0. A call past any epoch, including one far ahead,
    /// leaves `Pending` keys `Pending`.
    pub fn statuses(&self, _current_epoch: Epoch, _slot_in_epoch: u64) -> Vec<ForwardWindowStatus> {
        let states = self.states.lock();
        let mut statuses = Vec::with_capacity(states.by_pubkey.len());
        for state in states.by_pubkey.values() {
            statuses.push(Self::status_of(state));
        }
        statuses
    }

    /// Pubkeys still `Pending`, including those with no validator index yet.
    pub fn pending_keys(&self) -> Vec<PendingKey> {
        let states = self.states.lock();
        let mut keys = Vec::new();
        for (pubkey_hex, state) in states.by_pubkey.iter() {
            if let ValidatorState::Pending { next_check_epoch, .. } = state {
                keys.push(PendingKey {
                    pubkey_hex: pubkey_hex.clone(),
                    next_check_epoch: *next_check_epoch,
                });
            }
        }
        keys.sort_by(|a, b| a.pubkey_hex.cmp(&b.pubkey_hex));
        keys
    }

    /// Apply one epoch's liveness answer, taken at `(current_epoch, slot_in_epoch)`.
    ///
    /// # Pubkey-hex key contract (SEC-001)
    ///
    /// Each `ValidatorLivenessData.index` MUST be the lowercase
    /// `hex::encode(pubkey.to_bytes())` for that validator. The caller
    /// translates beacon-node numeric indices first and omits any index it
    /// cannot translate.
    ///
    /// # What counts
    ///
    /// For each `Pending` key with `epoch >= next_check_epoch`:
    ///
    /// - Index present and any sample `is_live` (OR-fold over duplicates) →
    ///   `Detected`.
    /// - Index present, not live, `epoch == current_epoch - 1`, and
    ///   `slot_in_epoch >= CLOSED_EPOCH_SLOT` → decrement `remaining` and set
    ///   `next_check_epoch = epoch + 1`. `remaining == 0` → `Safe`.
    /// - Index absent → the key is returned and is not decremented.
    ///
    /// Epochs before `next_check_epoch`, and not-live answers that are not a
    /// closed previous epoch, do not change state and are not returned.
    ///
    /// The returned pubkey-hex list is sorted. Callers must log or retry it:
    /// a missing answer never opens the gate.
    ///
    /// One epoch on its own may open the gate. The production loop fetches the
    /// previous epoch and the current epoch first and applies both through
    /// [`Self::apply_liveness_tick`], so a live current epoch is not dropped
    /// on the tick that would otherwise reach `Safe`.
    ///
    /// Test and `test-utils` only. Production applies ticks through
    /// [`Self::apply_liveness_tick`].
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use = "unobserved keys stay Pending; log or retry them"]
    pub fn observe_liveness(
        &self,
        epoch: Epoch,
        samples: &[ValidatorLivenessData],
        current_epoch: Epoch,
        slot_in_epoch: u64,
    ) -> Vec<String> {
        // OR-fold duplicates (SEC-008): any is_live=true wins. A first-wins
        // fold drops a later true. A last-wins fold drops an earlier true.
        let response = or_fold_samples(samples);

        let closed =
            current_epoch > 0 && epoch == current_epoch - 1 && slot_in_epoch >= CLOSED_EPOCH_SLOT;

        let latch_hook = self.latch_hook_snapshot();
        let mut states = self.states.lock();
        let mut unobserved = Vec::new();
        let mut arm_latch = false;
        let mut window_completed = false;
        let mut finished = Vec::new();
        for (key, state) in states.by_pubkey.iter_mut() {
            let ValidatorState::Pending { next_check_epoch, remaining } = *state else {
                continue;
            };
            if epoch < next_check_epoch {
                continue;
            }
            match response.get(key.as_str()).copied() {
                Some(true) => {
                    *state = ValidatorState::Detected;
                    arm_latch = true;
                }
                Some(false) if closed => {
                    let Some(next_check) = epoch.checked_add(1) else {
                        continue;
                    };
                    let next_remaining = remaining.saturating_sub(1);
                    if next_remaining == 0 {
                        *state = ValidatorState::Safe;
                        window_completed = true;
                        finished.push(key.clone());
                    } else {
                        *state = ValidatorState::Pending {
                            next_check_epoch: next_check,
                            remaining: next_remaining,
                        };
                    }
                }
                Some(false) => {}
                None => unobserved.push(key.clone()),
            }
        }
        if arm_latch && !states.detected_latch {
            states.detected_latch = true;
            states.window_skip_blocked = true;
            Self::fire_latch_hook(&latch_hook);
        }
        let clear_force = self.settle_finished_keys(&mut states, &finished, window_completed);
        drop(states);
        if clear_force {
            self.consume_force_window();
        }
        unobserved.sort();
        unobserved
    }

    /// Apply every answer fetched for one slot, under one lock.
    ///
    /// Live is decided first: any sample with `is_live` at an epoch at or
    /// after `next_check_epoch` moves that key to `Detected`, and no decrement
    /// runs for it. Otherwise a closed not-live previous epoch decrements.
    /// When `remaining` is 1, that decrement runs only if the current epoch's
    /// answer includes the key as not live. A failed query, a response that
    /// omits the key, or a missing current-epoch answer leaves the key
    /// `Pending`.
    ///
    /// A second answer for the same epoch that failed, or that omits the key,
    /// cancels that epoch's not-live. A live sample in either answer still
    /// detects.
    ///
    /// Returned pairs are `(epoch, pubkey-hex)` for a due key with no sample,
    /// sorted by epoch then pubkey. Signing stays at its previous value until
    /// this function returns.
    #[must_use = "unobserved keys stay Pending; log or retry them"]
    pub fn apply_liveness_tick(
        &self,
        answers: &[EpochLiveness],
        current_epoch: Epoch,
        slot_in_epoch: u64,
    ) -> Vec<(Epoch, String)> {
        self.apply_liveness_if(answers, current_epoch, slot_in_epoch, || true, || true)
            .unwrap_or_default()
    }

    /// [`Self::apply_liveness_tick`] with an epoch check under the state lock.
    ///
    /// The answers were fetched for `epoch_at_query` at `slot_at_query`.
    /// `epoch_unchanged` runs once while the state lock is held, before any
    /// state changes. It returns `true` when the clock still reads
    /// `epoch_at_query`. On `false`, every not-live decrement is skipped and
    /// live answers still detect, so a rollover after the caller's last read
    /// never counts a not-live answer against the old epoch.
    ///
    /// `epoch_unchanged` must not block: it is a clock read, such as an
    /// atomic load or `Instant::elapsed`. It must not call back into this
    /// machine.
    #[must_use = "unobserved keys stay Pending; log or retry them"]
    pub fn apply_liveness_tick_checked(
        &self,
        answers: &[EpochLiveness],
        epoch_at_query: Epoch,
        slot_at_query: u64,
        epoch_unchanged: &dyn Fn() -> bool,
    ) -> Vec<(Epoch, String)> {
        self.apply_liveness_if(answers, epoch_at_query, slot_at_query, epoch_unchanged, || true)
            .unwrap_or_default()
    }

    /// Apply live samples and skip every not-live decrement.
    ///
    /// This is [`Self::apply_liveness_tick_checked`] after an epoch change. A
    /// live answer still moves the key to `Detected`. A not-live answer does
    /// not decrement.
    #[must_use = "unobserved keys stay Pending; log or retry them"]
    pub fn apply_live_answers_only(&self, answers: &[EpochLiveness]) -> Vec<(Epoch, String)> {
        self.apply_liveness_if(answers, 0, 0, || false, || true).unwrap_or_default()
    }

    /// [`Self::apply_liveness_tick_checked`], applied only if `admit` returns
    /// `true`.
    ///
    /// `admit` runs under the state lock, before any state changes. For every
    /// reader of this machine the check and the batch are one step. The state
    /// lock does not exclude writers of whatever `admit` reads: a caller that
    /// needs them excluded until the batch is written holds its own lock
    /// across this call, taken before the state lock. A refused batch changes
    /// nothing and returns `None`. `admit` must not call back into this
    /// machine.
    ///
    /// After `admit` returns `true`, `epoch_unchanged` runs once under the
    /// same lock. `false` skips every not-live decrement.
    #[must_use = "unobserved keys stay Pending; log or retry them"]
    pub fn apply_liveness_if(
        &self,
        answers: &[EpochLiveness],
        current_epoch: Epoch,
        slot_in_epoch: u64,
        epoch_unchanged: impl FnOnce() -> bool,
        admit: impl FnOnce() -> bool,
    ) -> Option<Vec<(Epoch, String)>> {
        let folded: Vec<(Epoch, Option<HashMap<&str, bool>>)> = answers
            .iter()
            .map(|answer| (answer.epoch, answer.samples.as_deref().map(or_fold_samples)))
            .collect();
        let closed_slot = slot_in_epoch >= CLOSED_EPOCH_SLOT;

        let latch_hook = self.latch_hook_snapshot();
        let mut states = self.states.lock();
        if !admit() {
            return None;
        }
        let skip_decrement = !epoch_unchanged();
        let mut unobserved = Vec::new();
        let mut arm_latch = false;
        let mut window_completed = false;
        let mut finished = Vec::new();
        for (key, state) in states.by_pubkey.iter_mut() {
            let ValidatorState::Pending { next_check_epoch, remaining } = *state else {
                continue;
            };

            let mut saw_live = false;
            let mut closed_not_live_epoch: Option<Epoch> = None;
            let mut current_not_live = false;
            let mut blocked: HashSet<Epoch> = HashSet::new();
            for (epoch, response) in &folded {
                if *epoch < next_check_epoch {
                    continue;
                }
                match response {
                    None => {
                        unobserved.push((*epoch, key.clone()));
                        blocked.insert(*epoch);
                    }
                    Some(samples) => match samples.get(key.as_str()).copied() {
                        Some(true) => saw_live = true,
                        Some(false) => {
                            let previous =
                                current_epoch > 0 && *epoch == current_epoch - 1 && closed_slot;
                            if previous {
                                closed_not_live_epoch = Some(*epoch);
                            }
                            if *epoch == current_epoch {
                                current_not_live = true;
                            }
                        }
                        None => {
                            unobserved.push((*epoch, key.clone()));
                            blocked.insert(*epoch);
                        }
                    },
                }
            }

            if saw_live {
                unobserved.retain(|(_, pubkey)| pubkey != key);
                *state = ValidatorState::Detected;
                arm_latch = true;
                continue;
            }
            if skip_decrement {
                continue;
            }
            let Some(epoch) = closed_not_live_epoch else { continue };
            if blocked.contains(&epoch) {
                continue;
            }
            if blocked.contains(&current_epoch) {
                current_not_live = false;
            }
            // The last count would open the gate. It needs a successful
            // not-live answer for the epoch being entered.
            if remaining == 1 && !current_not_live {
                continue;
            }
            let Some(next_check) = epoch.checked_add(1) else { continue };
            let next_remaining = remaining.saturating_sub(1);
            if next_remaining == 0 {
                *state = ValidatorState::Safe;
                window_completed = true;
                finished.push(key.clone());
            } else {
                *state = ValidatorState::Pending {
                    next_check_epoch: next_check,
                    remaining: next_remaining,
                };
            }
        }
        if arm_latch && !states.detected_latch {
            states.detected_latch = true;
            states.window_skip_blocked = true;
            Self::fire_latch_hook(&latch_hook);
        }
        let clear_force = self.settle_finished_keys(&mut states, &finished, window_completed);
        drop(states);
        if clear_force {
            self.consume_force_window();
        }
        unobserved.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Some(unobserved)
    }

    /// Drop `Pending`, `Safe`, or `Unmonitored` state so the next register starts fresh.
    ///
    /// [`ValidatorState::Detected`] stays. A DELETE then re-import in this process
    /// does not open a new window (FU-A2a).
    ///
    /// The key also leaves the force-window set, but a cancel never releases the
    /// forced window. The file stays until a window completes while the forced
    /// set is empty and the latch is clear. While the latch is set, the file
    /// stays for the life of the process.
    ///
    /// The key also leaves the [`WindowRecord`] before this returns, so the
    /// next boot gives it a full window. That can write a file.
    pub fn cancel(&self, pubkey: &crypto::PublicKey) {
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let mut states = self.states.lock();
        if matches!(states.by_pubkey.get(&pubkey_hex), Some(ValidatorState::Detected)) {
            return;
        }
        let monitored = states.by_pubkey.remove(&pubkey_hex).is_some();
        states.force_window_keys.remove(&pubkey_hex);
        states.window_complete.remove(&pubkey_hex);
        states.window_completed_at.remove(&pubkey_hex);
        drop(states);
        // A DELETE cancels two times, and the second time under the lifecycle
        // lock. Only the first one can write.
        if monitored {
            self.forget_window(&pubkey_hex);
        }
    }

    /// Note the completed windows of `finished`, and drop those keys from the
    /// force-window set. `true` when that set is now empty and the file may be
    /// removed.
    fn settle_finished_keys(
        &self,
        states: &mut MachineStates,
        finished: &[String],
        window_completed: bool,
    ) -> bool {
        for key in finished {
            states.force_window_keys.remove(key);
            states.window_complete.insert(key.clone());
            match (self.window_clock)() {
                Some(now) => states.window_completed_at.insert(key.clone(), now),
                None => states.window_completed_at.remove(key),
            };
        }
        window_completed
            && states.force_window_owed
            && states.force_window_keys.is_empty()
            && !states.detected_latch
    }

    /// Read-only status inspection for a single validator.
    pub fn status(&self, pubkey: &crypto::PublicKey) -> ForwardWindowStatus {
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let states = self.states.lock();
        match states.by_pubkey.get(&pubkey_hex) {
            None => ForwardWindowStatus::Unmonitored,
            Some(state) => Self::status_of(state),
        }
    }

    fn status_of(state: &ValidatorState) -> ForwardWindowStatus {
        match state {
            ValidatorState::Unmonitored => ForwardWindowStatus::Unmonitored,
            ValidatorState::Pending { .. } => ForwardWindowStatus::Pending,
            ValidatorState::Safe => ForwardWindowStatus::Safe,
            ValidatorState::Detected => ForwardWindowStatus::Detected,
        }
    }
}

impl SigningEnablement for ForwardWindowMachine {
    /// Returns `true` only when this key is `Safe` and the detection latch is clear.
    ///
    /// The latch is read first, under the same states lock as the per-key status.
    /// While it is set, every key returns `false`, including keys that are still
    /// `Safe`. `Pending`, `Detected`, and `Unmonitored` also return `false`, and
    /// so does a key whose hold [`Self::release_hold`] is releasing.
    ///
    /// A check that runs after the latch was stored is refused. A non-slashable
    /// sign whose check already returned `true` may finish. A slashable sign
    /// is checked again via [`Self::blocked_by_doppelganger`] after reserve.
    fn is_signing_enabled(&self, pubkey: &crypto::PublicKey) -> bool {
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let admission = self.admission_hook_snapshot();
        let states = self.states.lock();
        let enabled = !states.detected_latch
            && !states.releasing_hold.contains_key(&pubkey_hex)
            && matches!(states.by_pubkey.get(&pubkey_hex), Some(ValidatorState::Safe));
        if let Some(hook) = admission {
            hook(enabled);
        }
        enabled
    }

    fn voluntary_exit_only(&self) -> bool {
        false
    }

    fn blocked_by_doppelganger(&self, pubkey: &crypto::PublicKey) -> bool {
        self.signing_closed_by_detection(pubkey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use crate::{MemoryWindowRecord, MAX_HOLD_RELEASE_DELAY};

    thread_local! {
        /// The next [`sync_parent_dir`] on this thread fsyncs this handle in
        /// place of the directory that it opened.
        pub(super) static DIR_HANDLE_SWAP: std::cell::RefCell<Option<std::fs::File>> =
            const { std::cell::RefCell::new(None) };
    }

    #[test]
    fn observe_liveness_is_gated_to_test_utils() {
        let src = include_str!("forward_window.rs");
        let at = src.find("pub fn observe_liveness").expect("observe_liveness");
        let mut near = src[..at].lines().rev().take(8);
        assert!(
            near.any(|line| line.contains("cfg(any(test, feature = \"test-utils\"))")),
            "observe_liveness must not compile outside test or test-utils"
        );
    }

    fn machine() -> ForwardWindowMachine {
        let db: Arc<dyn slashing::SlashingDbReader> =
            Arc::new(slashing::SlashingDb::open_in_memory().expect("memory db"));
        ForwardWindowMachine::new(db, 1, [0x11; 32]).with_confirmed_genesis()
    }

    fn pubkey() -> crypto::PublicKey {
        crypto::SecretKey::generate().public_key()
    }

    fn detect(machine: &ForwardWindowMachine, pubkey: &crypto::PublicKey, epoch: Epoch) {
        let samples =
            vec![ValidatorLivenessData { index: hex::encode(pubkey.to_bytes()), is_live: true }];
        let _ = machine.apply_liveness_tick(
            &[EpochLiveness { epoch, samples: Some(samples) }],
            epoch,
            0,
        );
    }

    fn not_live_tick(pubkey: &crypto::PublicKey, current: Epoch) -> [EpochLiveness; 2] {
        let sample =
            || ValidatorLivenessData { index: hex::encode(pubkey.to_bytes()), is_live: false };
        [current - 1, current].map(|epoch| EpochLiveness { epoch, samples: Some(vec![sample()]) })
    }

    /// A refused batch changes nothing: not the count, not `Safe`, not a detection.
    #[test]
    fn a_refused_liveness_batch_changes_nothing() {
        let machine = machine();
        let key = pubkey();
        machine.register(&key, 10);
        let first = not_live_tick(&key, 11);
        let admitted =
            machine.apply_liveness_if(&first, 11, crate::CLOSED_EPOCH_SLOT, || true, || true);
        assert_eq!(admitted, Some(Vec::new()));
        let counted = machine.pending_keys();
        assert_eq!(counted.iter().map(|k| k.next_check_epoch).collect::<Vec<_>>(), vec![11]);

        let closing = not_live_tick(&key, 12);
        let refused =
            machine.apply_liveness_if(&closing, 12, crate::CLOSED_EPOCH_SLOT, || true, || false);
        assert_eq!(refused, None);
        assert_eq!(
            machine.status(&key),
            ForwardWindowStatus::Pending,
            "a refused batch does not open"
        );
        assert_eq!(machine.pending_keys(), counted, "and does not count");
        let live = [EpochLiveness {
            epoch: 12,
            samples: Some(vec![ValidatorLivenessData {
                index: hex::encode(key.to_bytes()),
                is_live: true,
            }]),
        }];
        assert_eq!(machine.apply_liveness_if(&live, 12, 0, || false, || false), None);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Pending, "nor detect");
        assert!(!machine.detected_latch());

        let admitted =
            machine.apply_liveness_if(&closing, 12, crate::CLOSED_EPOCH_SLOT, || true, || true);
        assert_eq!(admitted, Some(Vec::new()));
        assert_eq!(machine.status(&key), ForwardWindowStatus::Safe, "the same batch, admitted");
    }

    /// A live-only pass detects a live key, counts no not-live answer and
    /// reports a due key with no sample.
    #[test]
    fn a_live_only_pass_detects_and_never_counts() {
        let machine = machine();
        let (live, quiet, silent) = (pubkey(), pubkey(), pubkey());
        for key in [&live, &quiet, &silent] {
            machine.register(key, 10);
        }
        let sample = |key: &crypto::PublicKey, is_live| ValidatorLivenessData {
            index: hex::encode(key.to_bytes()),
            is_live,
        };
        let answers = [EpochLiveness {
            epoch: 10,
            samples: Some(vec![sample(&live, true), sample(&quiet, false)]),
        }];

        let unobserved = machine.apply_live_answers_only(&answers);

        assert_eq!(machine.status(&live), ForwardWindowStatus::Detected);
        assert_eq!(machine.status(&quiet), ForwardWindowStatus::Pending);
        let quiet_hex = hex::encode(quiet.to_bytes());
        let quiet_next = machine
            .pending_keys()
            .into_iter()
            .find(|key| key.pubkey_hex == quiet_hex)
            .map(|key| key.next_check_epoch);
        assert_eq!(quiet_next, Some(10), "a not-live answer is not counted");
        assert_eq!(unobserved, vec![(10, hex::encode(silent.to_bytes()))]);
    }

    /// The admission check runs while the state lock is held.
    #[test]
    fn liveness_admission_runs_under_the_state_lock() {
        let machine = machine();
        let key = pubkey();
        machine.register(&key, 10);
        let mut checked = false;
        let admitted = machine.apply_liveness_if(
            &not_live_tick(&key, 11),
            11,
            crate::CLOSED_EPOCH_SLOT,
            || true,
            || {
                checked = true;
                machine.states.try_lock().is_none()
            },
        );
        assert!(checked, "admit ran");
        assert_eq!(admitted, Some(Vec::new()), "admit saw the state lock held");
    }

    /// The helper registers one key at epoch 10 and applies one checked tick
    /// at epoch 11 and slot `CLOSED_EPOCH_SLOT`. These conditions apply:
    /// - The epoch check returns `unchanged`.
    /// - Epoch 10 is not live. Epoch 11 is live only if `is_live` is true.
    ///
    /// The helper returns the next check epoch, the status, the number of
    /// epoch checks, and whether each check saw the state lock held.
    fn checked_tick(
        unchanged: bool,
        is_live: bool,
    ) -> (Vec<Epoch>, ForwardWindowStatus, u32, bool) {
        let machine = machine();
        let key = pubkey();
        machine.register(&key, 10);
        let mut answers = not_live_tick(&key, 11);
        answers[1].samples =
            Some(vec![ValidatorLivenessData { index: hex::encode(key.to_bytes()), is_live }]);
        let calls = std::cell::Cell::new(0);
        let held = std::cell::Cell::new(true);
        let epoch_unchanged = || {
            calls.set(calls.get() + 1);
            held.set(held.get() && machine.states.try_lock().is_none());
            unchanged
        };
        let unobserved =
            machine.apply_liveness_tick_checked(&answers, 11, CLOSED_EPOCH_SLOT, &epoch_unchanged);
        assert_eq!(unobserved, Vec::new(), "Each due epoch must have a sample for the key.");
        let next = machine.pending_keys().iter().map(|k| k.next_check_epoch).collect();
        (next, machine.status(&key), calls.get(), held.get())
    }

    /// The test checks these results:
    /// - The machine calls the epoch closure once while it holds the state lock.
    /// - An unchanged epoch permits the not-live decrement.
    /// - A changed epoch skips the not-live decrement.
    /// - A live answer still detects the key after an epoch change.
    #[test]
    fn checked_apply_decrements_only_when_the_epoch_is_unchanged() {
        let (next, status, calls, held) = checked_tick(true, false);
        assert_eq!(next, vec![11], "An unchanged epoch must apply the not-live decrement.");
        assert_eq!(
            status,
            ForwardWindowStatus::Pending,
            "One decrement must not finish a window of two."
        );
        assert_eq!(calls, 1, "The machine must check the epoch one time.");
        assert!(held, "The epoch check must run while the state lock is held.");

        let (next, status, calls, held) = checked_tick(false, false);
        assert_eq!(next, vec![10], "A changed epoch must skip the not-live decrement.");
        assert_eq!(
            status,
            ForwardWindowStatus::Pending,
            "A skipped decrement must keep the key Pending."
        );
        assert_eq!(calls, 1, "The machine must check the epoch one time.");
        assert!(held, "The epoch check must run while the state lock is held.");

        let (next, status, _, _) = checked_tick(false, true);
        assert_eq!(next, Vec::<Epoch>::new(), "A detected key must leave the pending list.");
        assert_eq!(
            status,
            ForwardWindowStatus::Detected,
            "A changed epoch must still apply the live sample."
        );
    }

    /// The test applies two refused batches to a key with one decrement left.
    /// These conditions apply:
    /// - The admission check returns `false`.
    /// - One batch has not-live answers for epochs 11 and 12 at a closed slot.
    /// - One batch has a live answer for epoch 12.
    /// - The epoch check counts its calls and returns `true`.
    ///
    /// The epoch check must not run. The count, the status and the latch must
    /// not change.
    #[test]
    fn a_refused_batch_does_not_call_the_epoch_check() {
        let machine = machine();
        let key = pubkey();
        machine.register(&key, 10);
        let first = not_live_tick(&key, 11);
        let admitted = machine.apply_liveness_if(&first, 11, CLOSED_EPOCH_SLOT, || true, || true);
        assert_eq!(admitted, Some(Vec::new()), "The machine must admit the first batch.");
        let counted = machine.pending_keys();
        assert_eq!(
            counted.iter().map(|k| k.next_check_epoch).collect::<Vec<_>>(),
            vec![11],
            "The first batch must count epoch 10."
        );

        let not_live = not_live_tick(&key, 12);
        let live = [EpochLiveness {
            epoch: 12,
            samples: Some(vec![ValidatorLivenessData {
                index: hex::encode(key.to_bytes()),
                is_live: true,
            }]),
        }];
        let calls = std::cell::Cell::new(0);
        for batch in [&not_live[..], &live[..]] {
            let epoch_unchanged = || {
                calls.set(calls.get() + 1);
                true
            };
            let refused =
                machine.apply_liveness_if(batch, 12, CLOSED_EPOCH_SLOT, epoch_unchanged, || false);
            assert_eq!(refused, None, "The machine must refuse the batch.");
            assert_eq!(calls.get(), 0, "A refused batch must not call the epoch check.");
            assert_eq!(
                machine.pending_keys(),
                counted,
                "A refused batch must not change the count."
            );
            assert_eq!(
                machine.status(&key),
                ForwardWindowStatus::Pending,
                "A refused batch must not change the status."
            );
            assert!(!machine.detected_latch(), "A refused batch must not set the detection latch.");
        }
    }

    #[test]
    fn detection_latch_blocks_signing_for_every_key() {
        let machine = machine();
        let safe = pubkey();
        let pending = pubkey();
        machine.register(&safe, 0);
        machine.register(&pending, 5);
        assert!(machine.is_signing_enabled(&safe), "epoch-0 register is Safe before detection");
        detect(&machine, &pending, 5);
        assert_eq!(machine.status(&pending), ForwardWindowStatus::Detected);
        assert_eq!(machine.status(&safe), ForwardWindowStatus::Safe);
        assert!(
            !machine.is_signing_enabled(&safe),
            "a Safe key must not sign after another key is Detected"
        );
        assert!(!machine.is_signing_enabled(&pending));
    }

    #[test]
    fn delete_then_reimport_of_a_detected_key_stays_detected() {
        let machine = machine();
        let key = pubkey();
        machine.register(&key, 5);
        detect(&machine, &key, 5);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Detected);
        machine.cancel(&key);
        machine.register_for_import(&key, 6);
        assert_eq!(
            machine.status(&key),
            ForwardWindowStatus::Detected,
            "DELETE then re-import must not open a fresh window"
        );
    }

    /// `register_for_import` concurrent with the detecting tick leaves Detected.
    ///
    /// The states lock already serializes the two writers, and register is
    /// idempotent for a non-`Unmonitored` key. This pins that guard: dropping
    /// it would let the import open a fresh `Pending` window.
    #[test]
    fn import_racing_detection_cannot_reset_detected() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let machine = Arc::new(machine());
        let key = pubkey();
        machine.register(&key, 5);
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let machine = Arc::clone(&machine);
            let key = key.clone();
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    machine.register_for_import(&key, 0);
                }
                machine.register_for_import(&key, 9);
            })
        };
        detect(&machine, &key, 5);
        stop.store(true, Ordering::SeqCst);
        worker.join().expect("import racer");
        assert_eq!(machine.status(&key), ForwardWindowStatus::Detected);
        assert!(machine.detected_latch(), "the detecting tick must store the latch");
        assert!(!machine.is_signing_enabled(&key));
    }

    struct Prior(u64);

    impl slashing::SlashingDbReader for Prior {
        fn last_signed_attestation(
            &self,
            _pubkey: &str,
            _gvr: &eth_types::Root,
        ) -> Option<slashing::TargetEpoch> {
            Some(self.0)
        }
    }

    /// A record of an earlier process that names `keys`.
    fn record_naming(keys: &[&crypto::PublicKey]) -> Arc<MemoryWindowRecord> {
        let complete = Some(keys.iter().map(|key| hex_of(key)).collect());
        Arc::new(MemoryWindowRecord { complete, ..Default::default() })
    }

    fn hex_of(key: &crypto::PublicKey) -> String {
        hex::encode(key.to_bytes())
    }

    /// Complete the window that a registration at `start` opened.
    fn complete_window(machine: &ForwardWindowMachine, key: &crypto::PublicKey, start: Epoch) {
        for current in start + 1..=start + 4 {
            let _ = machine.apply_liveness_tick(
                &not_live_tick(key, current),
                current,
                CLOSED_EPOCH_SLOT,
            );
        }
        assert_eq!(machine.status(key), ForwardWindowStatus::Safe, "the window must complete");
    }

    /// #628: recent history alone does not skip. An interchange import can
    /// write it for a key that another client signs for.
    #[test]
    fn recent_history_skips_only_for_a_recorded_key() {
        let (recorded, unrecorded) = (pubkey(), pubkey());
        let reader: Arc<dyn slashing::SlashingDbReader> = Arc::new(Prior(99));
        let machine = ForwardWindowMachine::new(Arc::clone(&reader), 2, [0x11; 32])
            .with_window_record(record_naming(&[&recorded]));
        machine.register(&recorded, 100);
        machine.register(&unrecorded, 100);
        assert_eq!(machine.status(&recorded), ForwardWindowStatus::Safe);
        assert_eq!(machine.status(&unrecorded), ForwardWindowStatus::Pending);

        let without = ForwardWindowMachine::new(reader, 2, [0x11; 32]);
        without.register(&recorded, 100);
        assert_eq!(
            without.status(&recorded),
            ForwardWindowStatus::Pending,
            "a machine without a record never skips"
        );
    }

    /// The record does not replace the history rule of
    /// [`should_skip_restart_monitoring`].
    #[test]
    fn a_recorded_key_with_old_history_runs_a_full_window() {
        let key = pubkey();
        let reader: Arc<dyn slashing::SlashingDbReader> = Arc::new(Prior(97));
        let machine = ForwardWindowMachine::new(reader, 2, [0x11; 32])
            .with_window_record(record_naming(&[&key]));
        machine.register(&key, 100);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Pending);
    }

    /// The save holds the keys that completed a window in this process and the
    /// keys that skipped it by the record. It holds no `Pending` key and no key
    /// that is `Safe` by the epoch-0 bypass.
    #[test]
    fn the_saved_windows_are_only_completed_or_recorded_ones() {
        let (skipped, completed, pending) = (pubkey(), pubkey(), pubkey());
        let record = record_naming(&[&skipped]);
        let reader: Arc<dyn slashing::SlashingDbReader> = Arc::new(Prior(99));
        let machine = ForwardWindowMachine::new(reader, 2, [0x11; 32])
            .with_window_record(Arc::clone(&record) as Arc<dyn WindowRecord>);
        machine.register(&skipped, 100);
        machine.register_for_import(&completed, 100);
        machine.register_for_import(&pending, 100);
        complete_window(&machine, &completed, 100);
        machine.save_completed_windows(104, &|_| true);
        let mut expected = vec![hex_of(&skipped), hex_of(&completed)];
        expected.sort();
        assert_eq!(*record.saved.lock(), Some((104, expected)));

        let record = record_naming(&[]);
        let machine = machine_with_recent_history()
            .with_window_record(Arc::clone(&record) as Arc<dyn WindowRecord>);
        let bypassed = pubkey();
        machine.register(&bypassed, 0);
        assert!(machine.is_signing_enabled(&bypassed), "the epoch-0 bypass must open the gate");
        machine.save_completed_windows(1, &|_| true);
        assert_eq!(*record.saved.lock(), Some((1, Vec::new())), "no window completed at epoch 0");
    }

    /// #628 review: a key that rvc does not sign for leaves the record. When it
    /// gets the right to sign later in the same process, it stays out: another
    /// client could sign for it in the time between.
    #[test]
    fn a_key_without_the_right_to_sign_leaves_the_record_and_stays_out() {
        let (signs, refused) = (pubkey(), pubkey());
        let record = record_naming(&[&signs, &refused]);
        let machine = machine_with_recent_history()
            .with_window_record(Arc::clone(&record) as Arc<dyn WindowRecord>);
        machine.register(&signs, 100);
        machine.register(&refused, 100);
        let refused_hex = hex_of(&refused);
        machine.save_completed_windows(100, &|pubkey_hex| pubkey_hex != refused_hex);
        assert_eq!(*record.saved.lock(), Some((100, vec![hex_of(&signs)])));
        assert_eq!(machine.status(&refused), ForwardWindowStatus::Safe, "the gate does not change");

        machine.save_completed_windows(101, &|_| true);
        assert_eq!(*record.saved.lock(), Some((101, vec![hex_of(&signs)])));
    }

    /// A DELETE and a new registration remove the key from the record. The
    /// second cancel of one DELETE does not write again.
    #[test]
    fn a_cancel_and_a_new_registration_forget_the_window() {
        let key = pubkey();
        let record = record_naming(&[&key]);
        let machine = machine_with_recent_history()
            .with_window_record(Arc::clone(&record) as Arc<dyn WindowRecord>);
        machine.register(&key, 100);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Safe);
        machine.register_for_import(&key, 100);
        assert!(record.forgotten.lock().is_empty(), "a key that is already held keeps its record");

        machine.cancel(&key);
        machine.cancel(&key);
        assert_eq!(*record.forgotten.lock(), vec![hex_of(&key)]);
        machine.save_completed_windows(100, &|_| true);
        assert_eq!(*record.saved.lock(), Some((100, Vec::new())), "a save must not bring it back");

        machine.register_for_import(&key, 100);
        assert_eq!(*record.forgotten.lock(), vec![hex_of(&key), hex_of(&key)]);
    }

    /// The clocks of a test. `None` is a failed read.
    type TestClock = Arc<parking_lot::Mutex<Option<ClockReading>>>;

    /// A machine with clocks that the test moves.
    fn machine_with_clock() -> (ForwardWindowMachine, TestClock) {
        let clock: TestClock = Arc::new(parking_lot::Mutex::new(Some(ClockReading {
            monotonic: Duration::from_secs(1_000_000),
            wall: Duration::from_secs(1_800_000_000),
        })));
        let read = Arc::clone(&clock);
        (machine().with_window_clock(Arc::new(move || *read.lock())), clock)
    }

    /// Move both clocks. A sleep of the computer looks the same.
    fn pass(clock: &TestClock, time: Duration) {
        let mut clock = clock.lock();
        let now = clock.as_mut().expect("the clock works");
        now.monotonic += time;
        now.wall += time;
    }

    /// End the hold of `key` at `epoch`. The key must not sign during the write.
    fn end_hold(machine: &ForwardWindowMachine, key: &crypto::PublicKey, epoch: Epoch) {
        let released = machine.release_hold(key, &|| epoch, || {
            assert!(!machine.is_signing_enabled(key), "the key must not sign during the release");
            Ok::<_, String>(true)
        });
        assert_eq!(released, Ok(true));
    }

    /// #1824: the key waits for a full new window, and that window opens the
    /// gate again.
    #[test]
    fn a_hold_that_ends_long_after_the_window_starts_a_new_window() {
        let (machine, clock) = machine_with_clock();
        let key = pubkey();
        machine.register_for_import(&key, 10);
        complete_window(&machine, &key, 10);
        pass(&clock, MAX_HOLD_RELEASE_DELAY + Duration::from_millis(1));

        end_hold(&machine, &key, 20);
        assert_eq!(
            machine.pending_keys(),
            [PendingKey { pubkey_hex: hex_of(&key), next_check_epoch: 21 }]
        );
        assert!(!machine.is_signing_enabled(&key));
        for (current, safe) in [(21, false), (22, false), (23, true)] {
            let _ = machine.apply_liveness_tick(
                &not_live_tick(&key, current),
                current,
                CLOSED_EPOCH_SLOT,
            );
            assert_eq!(machine.is_signing_enabled(&key), safe, "epoch {current}");
        }
    }

    /// A hold that ends in the normal course ends before the window. A short
    /// delay after the window is permitted too.
    #[test]
    fn a_hold_that_ends_on_time_starts_no_second_window() {
        let (machine, clock) = machine_with_clock();
        let (before, after) = (pubkey(), pubkey());
        for key in [&before, &after] {
            machine.register_for_import(key, 10);
        }
        end_hold(&machine, &before, 12);
        assert!(!machine.is_signing_enabled(&before), "the first window still runs");
        assert!(machine.pending_keys().iter().all(|key| key.next_check_epoch == 11));
        complete_window(&machine, &before, 10);
        assert!(machine.is_signing_enabled(&before));

        complete_window(&machine, &after, 10);
        pass(&clock, MAX_HOLD_RELEASE_DELAY);
        end_hold(&machine, &after, 14);
        assert!(machine.is_signing_enabled(&after), "the limit itself is not too late");
    }

    /// The write starts before the window ends and returns long after it.
    #[test]
    fn a_release_write_that_outlasts_the_window_starts_a_new_window() {
        let (machine, clock) = machine_with_clock();
        let key = pubkey();
        machine.register_for_import(&key, 10);
        let released = machine.release_hold(&key, &|| 20, || {
            complete_window(&machine, &key, 10);
            pass(&clock, MAX_HOLD_RELEASE_DELAY * 2);
            Ok::<_, String>(true)
        });
        assert_eq!(released, Ok(true));
        assert_eq!(machine.status(&key), ForwardWindowStatus::Pending);
    }

    /// A failed write and an early wake leave the hold in place, so the store
    /// still keeps the key from its duties. The next release checks the age.
    #[test]
    fn a_hold_that_did_not_end_keeps_the_window() {
        let (machine, clock) = machine_with_clock();
        let key = pubkey();
        machine.register_for_import(&key, 10);
        complete_window(&machine, &key, 10);
        pass(&clock, MAX_HOLD_RELEASE_DELAY * 2);
        for refused in [Err("disk full"), Ok(false)] {
            assert_eq!(machine.release_hold(&key, &|| 20, || refused), refused);
            assert_eq!(machine.status(&key), ForwardWindowStatus::Safe, "{refused:?}");
            assert!(machine.is_signing_enabled(&key), "{refused:?}: the release block must end");
        }
        end_hold(&machine, &key, 20);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Pending);
    }

    /// #1824 review: the computer sleeps for two hours between the end of the
    /// window and the release, and another client can sign in that time. The
    /// warning names the age.
    #[tracing_test::traced_test]
    #[test]
    fn a_sleep_of_two_hours_before_the_release_starts_a_new_window() {
        let (machine, clock) = machine_with_clock();
        let key = pubkey();
        machine.register_for_import(&key, 10);
        complete_window(&machine, &key, 10);
        pass(&clock, Duration::from_secs(10));
        pass(&clock, Duration::from_secs(2 * 60 * 60));
        end_hold(&machine, &key, 20);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Pending);
        assert!(logs_contain("window_age=7210s (wall clock: 7210s)"));
    }

    /// The clock can fail when the window ends, or at the release. There is no
    /// other clock to use, so each one starts a new window.
    #[tracing_test::traced_test]
    #[test]
    fn a_clock_that_cannot_be_read_starts_a_new_window() {
        for fails_at_the_end_of_the_window in [true, false] {
            let (machine, clock) = machine_with_clock();
            let key = pubkey();
            let works = *clock.lock();
            machine.register_for_import(&key, 10);
            *clock.lock() = if fails_at_the_end_of_the_window { None } else { works };
            complete_window(&machine, &key, 10);
            *clock.lock() = if fails_at_the_end_of_the_window { works } else { None };
            end_hold(&machine, &key, 20);
            assert_eq!(
                machine.status(&key),
                ForwardWindowStatus::Pending,
                "fails at the end of the window: {fails_at_the_end_of_the_window}"
            );
        }
        assert!(logs_contain("window_age=not known"));
    }

    /// Two releases of one key overlap. The end of the first one must not open
    /// the gate for the second one.
    #[test]
    fn the_block_lasts_until_the_last_release_of_the_key_ends() {
        let (machine, _clock) = machine_with_clock();
        let key = pubkey();
        machine.register_for_import(&key, 10);
        complete_window(&machine, &key, 10);
        let released = machine.release_hold(&key, &|| 14, || {
            assert_eq!(machine.release_hold(&key, &|| 14, || Ok::<_, String>(false)), Ok(false));
            assert!(!machine.is_signing_enabled(&key), "the outer release still runs");
            Ok::<_, String>(true)
        });
        assert_eq!(released, Ok(true));
        assert!(machine.is_signing_enabled(&key));
        assert!(machine.states.lock().releasing_hold.is_empty());
    }

    /// #1824 review: the store already enables the key, and the age is not
    /// checked. A save at this moment must not record the key, because a crash
    /// would then skip the new window. Another key stays in the record.
    #[test]
    fn a_save_during_the_release_leaves_the_key_out() {
        let record = record_naming(&[]);
        let (machine, clock) = machine_with_clock();
        let machine = machine.with_window_record(Arc::clone(&record) as Arc<dyn WindowRecord>);
        let (key, other) = (pubkey(), pubkey());
        for key in [&key, &other] {
            machine.register_for_import(key, 10);
            complete_window(&machine, key, 10);
        }
        record.forgotten.lock().clear();
        let saved = |epoch| {
            machine.save_completed_windows(epoch, &|_| true);
            record.saved.lock().clone()
        };
        pass(&clock, MAX_HOLD_RELEASE_DELAY * 2);
        let released = machine.release_hold(&key, &|| 20, || {
            assert_eq!(*record.forgotten.lock(), vec![hex_of(&key)], "out before the write");
            assert_eq!(saved(20), Some((20, vec![hex_of(&other)])));
            Ok::<_, String>(true)
        });
        assert_eq!(released, Ok(true));
        assert_eq!(saved(21), Some((21, vec![hex_of(&other)])), "the new window still runs");
        complete_window(&machine, &key, 20);
        let mut both = vec![hex_of(&key), hex_of(&other)];
        both.sort();
        assert_eq!(saved(24), Some((24, both)), "the new window is recorded");
    }

    /// The caller must see that the record can still name the key.
    #[test]
    fn an_import_sees_whether_the_key_left_the_record() {
        let key = pubkey();
        for (forget_fails, expected) in [(false, Ok(())), (true, Err(KeyStaysInWindowRecord))] {
            let record = Arc::new(MemoryWindowRecord { forget_fails, ..Default::default() });
            let machine =
                machine().with_window_record(Arc::clone(&record) as Arc<dyn WindowRecord>);
            assert_eq!(machine.forget_for_import(&key), expected);
            assert_eq!(*record.forgotten.lock(), vec![hex_of(&key)]);
            assert_eq!(machine.status(&key), ForwardWindowStatus::Unmonitored);
        }
        assert_eq!(machine().forget_for_import(&key), Ok(()), "no record names no key");
    }

    /// The record still names the key, so a crash after the write would skip the
    /// window. The hold must stay.
    #[test]
    fn a_key_that_cannot_leave_the_record_keeps_its_hold() {
        let record = Arc::new(MemoryWindowRecord { forget_fails: true, ..Default::default() });
        let machine = machine().with_window_record(record);
        let key = pubkey();
        machine.register_for_import(&key, 10);
        let mut wrote = false;
        let released = machine.release_hold(&key, &|| 12, || {
            wrote = true;
            Ok::<_, String>(true)
        });
        assert_eq!((released, wrote), (Ok(false), false));
        assert!(machine.states.lock().releasing_hold.is_empty());
    }

    /// The boot skip gives no time for the window. The new window also takes
    /// the key out of the record, so a restart does not skip it.
    #[test]
    fn a_safe_key_without_a_window_time_starts_a_new_window_and_leaves_the_record() {
        let key = pubkey();
        let record = record_naming(&[&key]);
        let machine = machine_with_recent_history()
            .with_window_record(Arc::clone(&record) as Arc<dyn WindowRecord>);
        machine.register(&key, 100);
        assert!(machine.is_signing_enabled(&key), "fixture: the boot skip");

        end_hold(&machine, &key, 100);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Pending);
        assert_eq!(*record.forgotten.lock(), vec![hex_of(&key)]);
        machine.save_completed_windows(100, &|_| true);
        assert_eq!(*record.saved.lock(), Some((100, Vec::new())));
    }

    #[test]
    fn the_end_of_a_hold_keeps_a_detected_key_detected() {
        let (machine, clock) = machine_with_clock();
        let key = pubkey();
        machine.register_for_import(&key, 10);
        detect(&machine, &key, 11);
        pass(&clock, MAX_HOLD_RELEASE_DELAY * 2);
        end_hold(&machine, &key, 20);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Detected);
    }

    /// A key that comes and goes leaves no entry behind.
    #[test]
    fn a_cancel_drops_the_window_time() {
        let machine = machine();
        let key = pubkey();
        machine.register_for_import(&key, 10);
        complete_window(&machine, &key, 10);
        assert_eq!(machine.states.lock().window_completed_at.len(), 1);
        machine.cancel(&key);
        let states = machine.states.lock();
        assert!(states.window_completed_at.is_empty() && states.releasing_hold.is_empty());
    }

    fn machine_with_recent_history() -> ForwardWindowMachine {
        let reader: Arc<dyn slashing::SlashingDbReader> = Arc::new(Prior(99));
        ForwardWindowMachine::new(reader, 2, [0x11; 32])
            .with_confirmed_genesis()
            .with_window_record(Arc::new(MemoryWindowRecord::default()))
    }

    #[test]
    fn marker_file_disables_restart_skip_and_import_stays_pending() {
        let bare = machine_with_recent_history();
        let skipped = pubkey();
        bare.register(&skipped, 100);
        assert!(bare.is_signing_enabled(&skipped), "fixture must skip without a marker");

        let dir = std::env::temp_dir().join(format!(
            "rvc-dg-marker-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("marker");
        std::fs::write(&path, b"marker").expect("marker");
        let machine = machine_with_recent_history().with_detection_marker_path(path);
        let booted = pubkey();
        let imported = pubkey();
        machine.register(&booted, 100);
        machine.register_for_import(&imported, 100);
        assert_eq!(machine.status(&booted), ForwardWindowStatus::Pending);
        assert!(!machine.is_signing_enabled(&booted));
        assert_eq!(machine.status(&imported), ForwardWindowStatus::Pending);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unreadable_marker_path_disables_restart_skip() {
        let dir = std::env::temp_dir().join(format!(
            "rvc-dg-unreadable-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let not_a_dir = dir.join("file");
        std::fs::write(&not_a_dir, b"x").expect("file");
        let machine =
            machine_with_recent_history().with_detection_marker_path(not_a_dir.join("marker"));
        let key = pubkey();
        machine.register(&key, 100);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Pending);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_marker_disables_restart_skip() {
        let dir = std::env::temp_dir().join(format!(
            "rvc-dg-symlink-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("marker");
        std::os::unix::fs::symlink("missing-target", &path).expect("symlink");
        let machine = machine_with_recent_history().with_detection_marker_path(path);
        let key = pubkey();
        machine.register(&key, 100);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Pending);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn force_window_file_blocks_skip_until_a_window_completes() {
        let dir = std::env::temp_dir().join(format!(
            "rvc-dg-force-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("force");
        std::fs::write(&path, b"1\n").expect("force");
        let reader: Arc<dyn slashing::SlashingDbReader> = Arc::new(Prior(99));
        let machine = ForwardWindowMachine::new(reader, 1, [0x11; 32])
            .with_confirmed_genesis()
            .with_window_record(Arc::new(MemoryWindowRecord::default()))
            .with_force_window_path(path.clone());
        let key = pubkey();
        machine.register(&key, 100);
        assert_eq!(
            machine.status(&key),
            ForwardWindowStatus::Pending,
            "the force file must withhold a restart skip"
        );
        let not_live = |pk: &crypto::PublicKey| ValidatorLivenessData {
            index: hex::encode(pk.to_bytes()),
            is_live: false,
        };
        let _ = machine.observe_liveness(100, &[not_live(&key)], 101, crate::CLOSED_EPOCH_SLOT);
        assert_eq!(
            machine.status(&key),
            ForwardWindowStatus::Pending,
            "one epoch is not the window"
        );
        assert!(path.exists(), "the force file stays until the window finishes");
        let control: Arc<dyn slashing::SlashingDbReader> = Arc::new(Prior(99));
        let without = ForwardWindowMachine::new(control, 1, [0x11; 32])
            .with_confirmed_genesis()
            .with_window_record(Arc::new(MemoryWindowRecord::default()));
        let skipped = pubkey();
        without.register(&skipped, 100);
        assert!(
            without.is_signing_enabled(&skipped),
            "this history skips when the force file is absent"
        );
        let _ = machine.observe_liveness(101, &[not_live(&key)], 102, crate::CLOSED_EPOCH_SLOT);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Safe);
        assert!(!path.exists(), "a finished window removes the force file");

        let reader: Arc<dyn slashing::SlashingDbReader> = Arc::new(Prior(99));
        let later = ForwardWindowMachine::new(reader, 1, [0x11; 32])
            .with_confirmed_genesis()
            .with_window_record(Arc::new(MemoryWindowRecord::default()))
            .with_force_window_path(path);
        let again = pubkey();
        later.register(&again, 100);
        assert!(later.is_signing_enabled(&again), "the next boot may restart-skip");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The force file is one record for every key loaded while it was present.
    /// The first key to finish its window must not delete it.
    #[test]
    fn force_window_file_stays_until_every_loaded_key_finishes() {
        let dir = std::env::temp_dir().join(format!(
            "rvc-dg-force-many-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("force");
        std::fs::write(&path, b"1\n").expect("force");
        let reader: Arc<dyn slashing::SlashingDbReader> = Arc::new(Prior(99));
        let machine = ForwardWindowMachine::new(reader, 1, [0x11; 32])
            .with_confirmed_genesis()
            .with_window_record(Arc::new(MemoryWindowRecord::default()))
            .with_force_window_path(path.clone());
        let first = pubkey();
        let second = pubkey();
        machine.register(&first, 100);
        machine.register(&second, 100);
        assert_eq!(machine.status(&first), ForwardWindowStatus::Pending);
        assert_eq!(machine.status(&second), ForwardWindowStatus::Pending);
        let not_live = |pk: &crypto::PublicKey| ValidatorLivenessData {
            index: hex::encode(pk.to_bytes()),
            is_live: false,
        };
        let _ = machine.observe_liveness(100, &[not_live(&first)], 101, crate::CLOSED_EPOCH_SLOT);
        let _ = machine.observe_liveness(101, &[not_live(&first)], 102, crate::CLOSED_EPOCH_SLOT);
        assert_eq!(machine.status(&first), ForwardWindowStatus::Safe);
        assert_eq!(
            machine.status(&second),
            ForwardWindowStatus::Pending,
            "the key that has not finished stays withheld"
        );
        assert!(path.exists(), "the first finished key must not delete the force file");

        let reader: Arc<dyn slashing::SlashingDbReader> = Arc::new(Prior(99));
        let restarted = ForwardWindowMachine::new(reader, 1, [0x11; 32])
            .with_confirmed_genesis()
            .with_window_record(Arc::new(MemoryWindowRecord::default()))
            .with_force_window_path(path.clone());
        let late = pubkey();
        restarted.register(&late, 100);
        assert_eq!(
            restarted.status(&late),
            ForwardWindowStatus::Pending,
            "a restart before the other key finishes must still withhold skip"
        );

        let _ = machine.observe_liveness(100, &[not_live(&second)], 101, crate::CLOSED_EPOCH_SLOT);
        let _ = machine.observe_liveness(101, &[not_live(&second)], 102, crate::CLOSED_EPOCH_SLOT);
        assert_eq!(machine.status(&second), ForwardWindowStatus::Safe);
        assert!(
            !path.exists(),
            "the force file goes away only after every loaded key has finished"
        );
        let reader: Arc<dyn slashing::SlashingDbReader> = Arc::new(Prior(99));
        let after = ForwardWindowMachine::new(reader, 1, [0x11; 32])
            .with_confirmed_genesis()
            .with_window_record(Arc::new(MemoryWindowRecord::default()))
            .with_force_window_path(path);
        let again = pubkey();
        after.register(&again, 100);
        assert!(after.is_signing_enabled(&again), "the next boot may restart-skip");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn force_paths() -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "rvc-dg-cancel-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("force");
        std::fs::write(&path, b"1\n").expect("force");
        (dir, path)
    }

    fn force_machine(path: std::path::PathBuf) -> ForwardWindowMachine {
        let reader: Arc<dyn slashing::SlashingDbReader> = Arc::new(Prior(99));
        ForwardWindowMachine::new(reader, 1, [0x11; 32])
            .with_confirmed_genesis()
            .with_window_record(Arc::new(MemoryWindowRecord::default()))
            .with_force_window_path(path)
    }

    fn not_live(pk: &crypto::PublicKey) -> ValidatorLivenessData {
        ValidatorLivenessData { index: hex::encode(pk.to_bytes()), is_live: false }
    }

    /// Set the latch through an imported key, which is not charged to the force file.
    fn latch_through_an_imported_key(machine: &ForwardWindowMachine) {
        let imported = pubkey();
        machine.register_for_import(&imported, 100);
        detect(machine, &imported, 101);
        assert!(machine.detected_latch());
    }

    /// A new machine on the same path must not restart-skip a key with recent history.
    fn assert_a_fresh_boot_does_not_skip(path: &std::path::Path) {
        let later = force_machine(path.to_path_buf());
        let again = pubkey();
        later.register(&again, 100);
        assert_eq!(
            later.status(&again),
            ForwardWindowStatus::Pending,
            "epoch 100 with Prior(99) must not skip while the force file is there"
        );
    }

    /// F5: dropping one mid-window key leaves the force file for the other.
    #[test]
    fn cancel_one_forced_key_mid_window_keeps_the_file() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        let first = pubkey();
        let second = pubkey();
        machine.register(&first, 100);
        machine.register(&second, 100);
        assert_eq!(machine.status(&first), ForwardWindowStatus::Pending);
        machine.cancel(&first);
        assert_eq!(machine.status(&first), ForwardWindowStatus::Unmonitored);
        assert_eq!(machine.status(&second), ForwardWindowStatus::Pending);
        assert!(path.exists(), "the remaining mid-window key keeps the force file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F6: dropping the only mid-window key keeps the file. A later boot does
    /// not skip, and the next completed window consumes the file.
    #[test]
    fn cancel_the_only_forced_key_mid_window_keeps_the_file_until_a_window_completes() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        let key = pubkey();
        machine.register(&key, 100);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Pending);
        machine.cancel(&key);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Unmonitored);
        assert!(path.exists(), "a cancel does not release the forced window");

        let later = force_machine(path.clone());
        let again = pubkey();
        later.register(&again, 100);
        assert_eq!(
            later.status(&again),
            ForwardWindowStatus::Pending,
            "epoch 100 with Prior(99) must not skip while the force file is there"
        );

        let next = pubkey();
        machine.register(&next, 100);
        let _ = machine.observe_liveness(100, &[not_live(&next)], 101, crate::CLOSED_EPOCH_SLOT);
        let _ = machine.observe_liveness(101, &[not_live(&next)], 102, crate::CLOSED_EPOCH_SLOT);
        assert_eq!(machine.status(&next), ForwardWindowStatus::Safe);
        assert!(!path.exists(), "a completed window consumes the force file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 747-3: with the latch set, cancelling the last forced `Pending` key keeps the file.
    ///
    /// The latch comes from an imported key, which is not charged to the file.
    /// A detected forced key would stay in the forced set, so the set would not
    /// be empty after the cancel and the latch would not be what keeps the file.
    #[test]
    fn cancel_a_pending_forced_key_while_latched_keeps_the_file() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        latch_through_an_imported_key(&machine);
        let pending = pubkey();
        machine.register(&pending, 101);
        assert_eq!(machine.status(&pending), ForwardWindowStatus::Pending);
        machine.cancel(&pending);
        assert_eq!(machine.status(&pending), ForwardWindowStatus::Unmonitored);
        assert!(path.exists(), "a cancel while latched keeps the force file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The production paths, after the only forced key is deleted: a live-only
    /// pass or a tick that completes no window keeps the file, and a completed
    /// window consumes it.
    #[test]
    fn production_ticks_after_a_cancel_keep_the_file_until_a_window_completes() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        let deleted = pubkey();
        machine.register(&deleted, 100);
        machine.cancel(&deleted);
        let _ = machine.apply_live_answers_only(&[]);
        assert!(path.exists(), "a live-only pass with no answers keeps the file");
        let in_flight = EpochLiveness { epoch: 100, samples: Some(vec![not_live(&deleted)]) };
        let _ = machine.apply_live_answers_only(&[in_flight]);
        assert!(path.exists(), "a live-only pass with a not-live answer keeps the file");
        let _ = machine.apply_liveness_tick(&[], 101, crate::CLOSED_EPOCH_SLOT);
        assert!(path.exists(), "a tick that completes no window keeps the file");

        let key = pubkey();
        machine.register(&key, 101);
        let tick = |current: Epoch| {
            let answers = [current - 1, current]
                .map(|epoch| EpochLiveness { epoch, samples: Some(vec![not_live(&key)]) });
            let _ = machine.apply_liveness_tick(&answers, current, crate::CLOSED_EPOCH_SLOT);
        };
        tick(102);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Pending);
        assert!(path.exists(), "one epoch is not the window");
        tick(103);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Safe);
        assert!(!path.exists(), "a completed window consumes the force file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A forced key that completes its window while the latch is set keeps the file.
    #[test]
    fn a_window_completed_while_latched_keeps_the_file() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        latch_through_an_imported_key(&machine);
        let forced = pubkey();
        machine.register(&forced, 101);
        let _ = machine.observe_liveness(101, &[not_live(&forced)], 102, crate::CLOSED_EPOCH_SLOT);
        let _ = machine.observe_liveness(102, &[not_live(&forced)], 103, crate::CLOSED_EPOCH_SLOT);
        assert_eq!(machine.status(&forced), ForwardWindowStatus::Safe);
        assert!(path.exists(), "the latch keeps the force file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A window completed by a key that was never charged to the file keeps it.
    #[test]
    fn a_window_completed_by_an_uncharged_key_keeps_the_file() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        let imported = pubkey();
        machine.register_for_import(&imported, 100);
        let _ =
            machine.observe_liveness(101, &[not_live(&imported)], 102, crate::CLOSED_EPOCH_SLOT);
        let _ =
            machine.observe_liveness(102, &[not_live(&imported)], 103, crate::CLOSED_EPOCH_SLOT);
        assert_eq!(machine.status(&imported), ForwardWindowStatus::Safe);
        assert!(path.exists(), "no key was charged to the force file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F7: a finished key can be removed while a sibling is still in the window.
    #[test]
    fn cancel_a_safe_forced_key_keeps_the_file_while_a_sibling_is_pending() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        let first = pubkey();
        let second = pubkey();
        machine.register(&first, 100);
        machine.register(&second, 100);
        let _ = machine.observe_liveness(100, &[not_live(&first)], 101, crate::CLOSED_EPOCH_SLOT);
        let _ = machine.observe_liveness(101, &[not_live(&first)], 102, crate::CLOSED_EPOCH_SLOT);
        assert_eq!(machine.status(&first), ForwardWindowStatus::Safe);
        assert_eq!(machine.status(&second), ForwardWindowStatus::Pending);
        assert!(path.exists());
        machine.cancel(&first);
        assert_eq!(machine.status(&first), ForwardWindowStatus::Unmonitored);
        assert_eq!(machine.status(&second), ForwardWindowStatus::Pending);
        assert!(path.exists(), "the pending sibling keeps the force file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A cancel drops only its own key from the forced set.
    #[test]
    fn cancel_then_another_completed_window_keeps_the_file_while_a_forced_sibling_is_pending() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        let first = pubkey();
        let second = pubkey();
        machine.register(&first, 100);
        machine.register(&second, 100);
        machine.cancel(&first);
        let imported = pubkey();
        machine.register_for_import(&imported, 100);
        let _ =
            machine.observe_liveness(101, &[not_live(&imported)], 102, crate::CLOSED_EPOCH_SLOT);
        let _ =
            machine.observe_liveness(102, &[not_live(&imported)], 103, crate::CLOSED_EPOCH_SLOT);
        assert_eq!(machine.status(&imported), ForwardWindowStatus::Safe);
        assert_eq!(machine.status(&second), ForwardWindowStatus::Pending);
        assert!(path.exists(), "a forced sibling still in its window keeps the file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Cancelling the last forced key while a finished sibling is still loaded keeps the file.
    #[test]
    fn cancel_the_last_forced_key_after_a_sibling_finished_keeps_the_file() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        let pending = pubkey();
        let finished = pubkey();
        machine.register(&pending, 100);
        machine.register(&finished, 100);
        let _ =
            machine.observe_liveness(100, &[not_live(&finished)], 101, crate::CLOSED_EPOCH_SLOT);
        let _ =
            machine.observe_liveness(101, &[not_live(&finished)], 102, crate::CLOSED_EPOCH_SLOT);
        assert_eq!(machine.status(&finished), ForwardWindowStatus::Safe);
        machine.cancel(&pending);
        assert_eq!(machine.status(&finished), ForwardWindowStatus::Safe);
        assert!(path.exists(), "a cancel keeps the force file while a finished key is loaded");
        assert_a_fresh_boot_does_not_skip(&path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Cancelling an import, which was never charged to the file, keeps it.
    #[test]
    fn cancel_an_uncharged_import_after_the_forced_set_emptied_keeps_the_file() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        let forced = pubkey();
        let imported = pubkey();
        machine.register(&forced, 100);
        machine.register_for_import(&imported, 100);
        machine.cancel(&forced);
        assert!(path.exists(), "a cancel keeps the force file while an import is loaded");
        machine.cancel(&imported);
        assert_eq!(machine.status(&imported), ForwardWindowStatus::Unmonitored);
        assert!(path.exists(), "cancelling an uncharged import keeps the force file");
        assert_a_fresh_boot_does_not_skip(&path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Cancelling a key the machine never registered keeps the file.
    #[test]
    fn cancel_an_unknown_key_after_the_forced_set_emptied_keeps_the_file() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        let forced = pubkey();
        machine.register(&forced, 100);
        machine.cancel(&forced);
        machine.cancel(&pubkey());
        assert!(path.exists(), "cancelling an unknown key keeps the force file");
        assert_a_fresh_boot_does_not_skip(&path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With no key charged to the file, a cancel keeps it.
    #[test]
    fn cancel_with_no_key_charged_keeps_the_file() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        let imported = pubkey();
        machine.register_for_import(&imported, 100);
        machine.cancel(&imported);
        assert!(path.exists(), "a cancel keeps the force file when no key was charged to it");
        assert_a_fresh_boot_does_not_skip(&path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F8: a detected key is not cancelled, and the latch keeps the force file.
    #[test]
    fn cancel_a_detected_forced_key_stays_detected_and_keeps_the_file() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        let key = pubkey();
        machine.register(&key, 100);
        detect(&machine, &key, 100);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Detected);
        assert!(machine.detected_latch());
        machine.cancel(&key);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Detected);
        assert!(path.exists(), "a detected key does not consume the force file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two closed not-live ticks that finish a key registered at epoch 100.
    fn finish_on_production_ticks(machine: &ForwardWindowMachine, key: &crypto::PublicKey) {
        for current in [101, 102] {
            let _ = machine.apply_liveness_tick(
                &not_live_tick(key, current),
                current,
                crate::CLOSED_EPOCH_SLOT,
            );
        }
        assert_eq!(machine.status(key), ForwardWindowStatus::Safe);
    }

    /// A cancel keeps the charge of the file. A forced sibling that finishes
    /// later consumes it.
    #[test]
    fn a_forced_sibling_that_survives_a_cancel_consumes_the_file_when_it_finishes() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        let deleted = pubkey();
        let survivor = pubkey();
        machine.register(&deleted, 100);
        machine.register(&survivor, 100);
        machine.cancel(&deleted);
        finish_on_production_ticks(&machine, &survivor);
        assert!(!path.exists(), "the window of the forced survivor consumes the force file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// After the only forced key is cancelled, the next completed window
    /// consumes the file, also when an uncharged import completes it.
    #[test]
    fn an_import_window_after_the_only_forced_key_is_cancelled_consumes_the_file() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        let deleted = pubkey();
        machine.register(&deleted, 100);
        machine.cancel(&deleted);
        let imported = pubkey();
        machine.register_for_import(&imported, 99);
        finish_on_production_ticks(&machine, &imported);
        assert!(!path.exists(), "a completed window after the cancel consumes the force file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The production tick path: the first forced key to finish keeps the file
    /// while a forced sibling is still in its window.
    #[test]
    fn a_production_tick_that_finishes_one_forced_key_keeps_the_file_for_its_sibling() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        let first = pubkey();
        let second = pubkey();
        machine.register(&first, 100);
        machine.register(&second, 100);
        finish_on_production_ticks(&machine, &first);
        assert_eq!(machine.status(&second), ForwardWindowStatus::Pending);
        assert!(path.exists(), "a forced sibling still in its window keeps the force file");
        assert_a_fresh_boot_does_not_skip(&path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A delete that fails for a reason other than `NotFound` is logged, and
    /// the entry stays, so the next boot still does not skip.
    #[test]
    #[tracing_test::traced_test]
    fn a_failed_force_window_delete_is_logged_and_keeps_the_entry() {
        let (dir, file) = force_paths();
        std::fs::remove_file(&file).expect("remove the file");
        std::fs::create_dir(&file).expect("a directory at the force path");
        let machine = force_machine(file.clone());
        let key = pubkey();
        machine.register(&key, 100);
        assert_eq!(machine.status(&key), ForwardWindowStatus::Pending);
        finish_on_production_ticks(&machine, &key);
        assert!(file.is_dir(), "a failed delete keeps the entry");
        assert!(logs_contain("failed to remove the doppelganger force-window file"));
        assert_a_fresh_boot_does_not_skip(&file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A failed open of the directory after the delete is logged. The delete
    /// itself stands.
    #[cfg(unix)]
    #[test]
    #[tracing_test::traced_test]
    fn a_failed_directory_open_after_the_force_window_delete_is_logged() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        let key = pubkey();
        machine.register(&key, 100);
        // Write and search only: the delete works, the open of the directory fails.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o300)).expect("chmod");
        let unreadable = std::fs::File::open(&dir).is_err();
        if unreadable {
            finish_on_production_ticks(&machine, &key);
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        if !unreadable {
            eprintln!("skipped: this user can open a directory with mode 0300");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        assert!(!path.exists(), "the delete stands");
        assert!(logs_contain("failed to sync the directory of the doppelganger force-window file"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The directory opens, and its fsync fails: the error is logged and the
    /// delete stands. A pipe opens, but its fsync fails.
    #[test]
    #[tracing_test::traced_test]
    fn a_failed_directory_fsync_after_the_force_window_delete_is_logged() {
        let (dir, path) = force_paths();
        let machine = force_machine(path.clone());
        let key = pubkey();
        machine.register(&key, 100);
        let (reader, _writer) = std::io::pipe().expect("pipe");
        let unsyncable = std::fs::File::from(std::os::fd::OwnedFd::from(reader));
        let fsync_error = unsyncable.sync_all().expect_err("the fsync of a pipe must fail");
        DIR_HANDLE_SWAP.with(|swap| swap.replace(Some(unsyncable)));
        finish_on_production_ticks(&machine, &key);
        assert!(
            DIR_HANDLE_SWAP.with(|swap| swap.borrow().is_none()),
            "the delete opened the directory"
        );
        assert!(!path.exists(), "the delete stands");
        assert!(logs_contain("failed to sync the directory of the doppelganger force-window file"));
        assert!(
            logs_contain(&fsync_error.to_string()),
            "the fsync error is logged, not an open error: {fsync_error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A bare file name is in the current directory, as in `detection_marker`.
    #[test]
    fn the_directory_of_a_bare_force_window_name_is_the_current_directory() {
        let bare = std::path::Path::new(".rvc.doppelganger_force_window");
        assert_eq!(parent_dir(bare), std::path::Path::new("."));
        assert_eq!(parent_dir(std::path::Path::new("/data/force")), std::path::Path::new("/data"));
        sync_parent_dir(bare).expect("the current directory opens and syncs");
    }

    #[test]
    fn latch_blocks_epoch0_skip_for_a_key_registered_later() {
        let machine = machine();
        let detected = pubkey();
        machine.register(&detected, 5);
        detect(&machine, &detected, 5);
        let late = pubkey();
        machine.register(&late, 0);
        assert_eq!(machine.status(&late), ForwardWindowStatus::Pending);
        assert!(machine.is_detected(&detected));
        assert!(!machine.is_detected(&late));
    }
}
