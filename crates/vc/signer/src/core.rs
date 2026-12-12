//! Shared signing core: slashable (`sign_slashable`) and non-slashable
//! (`sign_nonslashable_core`).
//!
//! Both `SigningGate` (remote-signer path) and `SignerService` (VC path)
//! delegate here so timeout, enablement, and (on the slashable path) the
//! reserve → sign → reconcile flow stay in one place.
//!
//! # Timeout policy (fail-closed for remote backends)
//!
//! [`TimeoutPolicy`] is an **explicit** parameter with **no** `Default`. Call sites
//! must choose:
//!
//! - [`TimeoutPolicy::DiscardStagedRow`] — intended for **in-process** backends where
//!   cancelling/dropping the sign future means no externally durable slashable
//!   signature was produced; **reconcile** the reserved row on **timeout** (a
//!   failed delete retains — see [`SigningGateError::SigningFailed`]).
//! - [`TimeoutPolicy::RetainStagedRow`] — remote / unknown backends: the signer may
//!   already have signed when the client times out; leave the already-committed
//!   row. The error is still `SigningFailed("signer timed out")` — history is
//!   **retained**, not discarded (see [`SigningGateError::SigningFailed`] docs).
//!
//! ## Scope of `TimeoutPolicy`
//!
//! [`TimeoutPolicy`] is consulted on:
//!
//! 1. **Client-side timeout** (`tokio::time::timeout` elapsed).
//! 2. **Ambiguous non-timeout signer errors** (e.g. `RemoteSignerError`,
//!    transport/HTTP failures, invalid remote signature) — outcomes where the
//!    remote **may** already have signed. Under
//!    [`TimeoutPolicy::RetainStagedRow`] the reserved row stays committed
//!    (fail-closed). Under [`TimeoutPolicy::DiscardStagedRow`] it is reconciled
//!    (failed delete retains).
//!
//! Unambiguous **no-signature** outcomes reconcile under both policies:
//! `KeyNotFound`, `LocalRejected` (e.g. gRPC raw-root without remote I/O),
//! `UnsupportedSigningType`, and `UnsupportedDuty`.
//!
//! # `!Send` staging guards
//!
//! `StagedBlock` / `StagedAttestation` hold a `parking_lot::MutexGuard` and must not
//! cross a real `.await`. The core therefore runs stage + sign + finish inside
//! `tokio::task::spawn_blocking`, driving the async sign via
//! `Handle::block_on(timeout(...))` on that same thread.

use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::metrics::{
    attestation_sign_status, sign_type_from_op_name, slashing_result, tx_hold_kind, version_label,
    SignerMetrics,
};
use crypto::{PublicKey, Signature, Signer, SigningError};
use doppelganger::SigningEnablement;
use eth_types::{ForkName, Root};
use observability::logging::TruncatedPubkey;
use slashing::metrics::reconcile_outcome;
use slashing::{
    CommittedReservation, PubkeyScopedDb, ReconcileOutcome, ReservationKind, SlashingDb,
    SlashingError,
};
#[cfg(any(test, feature = "test-utils"))]
use slashing::{PendingAudit, StagedAttestation, StagedBlock};
use tracing::{error, warn};

use crate::error::SigningGateError;
use crate::locks::ValidatorLockMap;

/// Default per-sign timeout: 4 seconds — well under a 12-second Ethereum slot.
///
/// Bounding the signer call is mandatory because slashable staging holds the
/// SQLite single-writer connection mutex, and a wedged remote backend must not
/// hang the VC duty loop indefinitely (F37). Shared by `SigningGate` and
/// `SignerService` (ARCH-P1-6).
pub const DEFAULT_SIGN_TIMEOUT: Duration = Duration::from_secs(4);

// ── Non-slashable core ────────────────────────────────────────────────────────

/// Neutral failure of `sign_nonslashable_core`.
///
/// Wrappers map this onto [`SigningGateError`] or [`crate::SignerError`] so the
/// two crate boundaries keep their own error types (ARCH-5c / ARCH-P1-6).
#[derive(Debug)]
pub enum NonSlashableFailure {
    /// Client-side `tokio::time::timeout` elapsed before the backend returned.
    TimedOut {
        /// Configured timeout that elapsed.
        after: Duration,
    },
    /// Backend reported [`SigningError::KeyNotFound`].
    KeyNotFound,
    /// Any other backend [`SigningError`].
    Backend(SigningError),
    /// [`SigningEnablement::is_signing_enabled`] returned `false`.
    Blocked,
    /// The sign-start check refused just before the backend call, for this
    /// cause. The backend was not called.
    Refused(StartRefusal),
    /// The backend returned a signature, and then the sign-start check
    /// refused for this cause. The signature is dropped.
    Dropped(StartRefusal),
}

/// The sign-start gate: the checks just before the backend call and again
/// after the backend returns.
///
/// The gate reads the beacon admission, then the store gate, then the
/// admission again, then the doppelganger detection latch. The admission check
/// reads the generation atomics, and the store gate reads the validator store
/// under its state lock. The store read can wait for that lock, so the gate
/// reads the admission and the detection latch after it.
///
/// A detection takes priority: it gives
/// [`SigningGateError::BlockedByDoppelganger`], also when the admission moved.
/// Otherwise a moved admission gives
/// [`SigningGateError::BeaconAdmissionRevoked`], and a store refusal gives
/// [`SigningGateError::BlockedByDoppelganger`].
///
/// The check and the backend call have no await between them, and the check
/// holds no lock after it returns. So this check is the start boundary: a
/// change that completes after it is a change during the backend call, and the
/// check after the backend returns drops the signature. This includes a
/// detection that latches during the backend call while the admission and the
/// store hold.
///
/// Only a `SignerService` with a store gate has one. With no store gate
/// (`SigningGate`, signer-server), [`start_check`] reads only the detection
/// latch at the same two points.
pub(crate) struct StartGate<'a> {
    /// The store gate of the service.
    pub(crate) store: &'a crate::StoreGate,
    /// The admission of the caller task.
    pub(crate) admission: &'a crate::CapturedAdmission,
}

impl StartGate<'_> {
    /// The refusal for `duty`, or `None` when the sign can start or its
    /// signature can go to the caller. `detected` reads the doppelganger
    /// detection latch of the key, at each call.
    pub(crate) fn refusal(
        &self,
        pubkey: &[u8; 48],
        duty: doppelganger::SigningDuty,
        detected: impl FnOnce() -> bool,
    ) -> Option<StartRefusal> {
        let revoked = || crate::admission_revoked_by(self.admission, duty);
        let refused = revoked() || !(self.store)(pubkey, duty);
        let revoked = revoked();
        if detected() {
            Some(StartRefusal::Detected)
        } else if revoked {
            Some(StartRefusal::AdmissionRevoked)
        } else if refused {
            Some(StartRefusal::StoreRefused)
        } else {
            None
        }
    }
}

/// The cause of a refusal of the sign-start check.
///
/// The logs name the cause. [`Self::error`] gives the error of the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartRefusal {
    /// The doppelganger detection latch of the key is set.
    Detected,
    /// The beacon admission of the caller task moved.
    AdmissionRevoked,
    /// The store gate refused the key.
    StoreRefused,
}

impl StartRefusal {
    /// The error that the caller gets. A store refusal follows the
    /// doppelganger rule.
    #[must_use]
    pub fn error(self) -> SigningGateError {
        match self {
            Self::Detected | Self::StoreRefused => SigningGateError::BlockedByDoppelganger,
            Self::AdmissionRevoked => SigningGateError::BeaconAdmissionRevoked,
        }
    }
}

impl std::fmt::Display for StartRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Detected => "doppelganger detection",
            Self::AdmissionRevoked => "beacon node admission revoked",
            Self::StoreRefused => "the validator store refused the key",
        })
    }
}

/// The sign-start check, just before the backend call and again when the
/// backend returns a signature.
///
/// With a [`StartGate`], it runs that gate. With no store gate (`SigningGate`,
/// signer-server), it reads only the doppelganger detection latch. So a
/// detection that latches during the backend call drops the signature on both
/// paths.
pub(crate) fn start_check(
    gate: Option<&StartGate<'_>>,
    pubkey: &[u8; 48],
    duty: doppelganger::SigningDuty,
    detected: impl FnOnce() -> bool,
) -> Option<StartRefusal> {
    match gate {
        Some(gate) => gate.refusal(pubkey, duty, detected),
        None => detected().then_some(StartRefusal::Detected),
    }
}

/// Shared non-slashable signing flow: enablement → BLS sign with timeout.
///
/// `SigningGate` and `SignerService` supply policy inputs (enablement impl,
/// backend, timeout) and map [`NonSlashableFailure`] onto their own error type.
///
/// # No-lock invariant
///
/// This helper deliberately does **NOT** acquire the per-pubkey
/// `ValidatorLockMap` lock and does **NOT** call any of
/// `PubkeyScopedDb`, `stage_block`, `stage_attestation`, or `commit`.
/// Non-slashable operations have no slashing-DB transaction to serialize,
/// so the lock is unnecessary overhead.
///
/// **If a future variant of this helper needs to write to the slashing DB,
/// it MUST add the per-pubkey lock and the staging/commit/discard pattern
/// used by `sign_block` / `sign_attestation`.**
///
/// # TOCTOU note
///
/// The enablement check is not atomic with the backend call. Detection can
/// land after [`signing_allowed`] returns true. A slashable sign that has not
/// yet called BLS is refused by the post-reserve check and keeps its reserved
/// row. A BLS call that has already started, including a request already sent
/// to a remote signer, still finishes inside the timeout.
///
/// For a `SignerService` with a store gate, the [`StartGate`] reads the
/// detection latch, the beacon admission and the store gate just before the
/// backend call and again when the backend returns. A refusal after the
/// backend returned drops the signature ([`NonSlashableFailure::Dropped`]).
/// With no store gate (`SigningGate`, signer-server), [`start_check`] reads
/// only the detection latch at the same two points. So on both paths, a
/// detection during the backend call drops the signature.
///
/// [`signing_allowed`]: doppelganger::signing_allowed
pub(crate) async fn sign_nonslashable_core(
    enablement: &dyn SigningEnablement,
    signer: &dyn Signer,
    pubkey: &PublicKey,
    signing_root: Root,
    sign_timeout: Duration,
    duty: doppelganger::SigningDuty,
    gate: Option<StartGate<'_>>,
) -> Result<Signature, NonSlashableFailure> {
    #[cfg(any(test, feature = "test-utils"))]
    {
        return sign_nonslashable_inner(
            enablement,
            signer,
            pubkey,
            signing_root,
            sign_timeout,
            duty,
            gate,
            None,
        )
        .await;
    }
    #[cfg(not(any(test, feature = "test-utils")))]
    {
        sign_nonslashable_inner(enablement, signer, pubkey, signing_root, sign_timeout, duty, gate)
            .await
    }
}

/// Same flow as [`sign_nonslashable_core`], parking after the enablement check.
///
/// The barrier is after the doppelganger check and before the [`StartGate`].
/// Its `after_start_check` runs just after the [`StartGate`]. Test builds only.
#[cfg(any(test, feature = "test-utils"))]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn sign_nonslashable_core_paused(
    enablement: &dyn SigningEnablement,
    signer: &dyn Signer,
    pubkey: &PublicKey,
    signing_root: Root,
    sign_timeout: Duration,
    duty: doppelganger::SigningDuty,
    gate: Option<StartGate<'_>>,
    after_check: Option<Arc<dyn PreReserveBarrier>>,
) -> Result<Signature, NonSlashableFailure> {
    sign_nonslashable_inner(
        enablement,
        signer,
        pubkey,
        signing_root,
        sign_timeout,
        duty,
        gate,
        after_check,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn sign_nonslashable_inner(
    enablement: &dyn SigningEnablement,
    signer: &dyn Signer,
    pubkey: &PublicKey,
    signing_root: Root,
    sign_timeout: Duration,
    duty: doppelganger::SigningDuty,
    gate: Option<StartGate<'_>>,
    #[cfg(any(test, feature = "test-utils"))] after_check: Option<Arc<dyn PreReserveBarrier>>,
) -> Result<Signature, NonSlashableFailure> {
    // `duty` is matched exhaustively in `signing_allowed`. Only
    // `SigningDuty::VoluntaryExit` unlocks an exit-only enablement.
    if !doppelganger::signing_allowed(enablement, pubkey, duty) {
        return Err(NonSlashableFailure::Blocked);
    }

    #[cfg(any(test, feature = "test-utils"))]
    if let Some(barrier) = &after_check {
        barrier.wait().await;
    }

    let pubkey_bytes = pubkey.to_bytes();
    // There is no await between this check and the backend call below.
    let detected = || enablement.blocked_by_doppelganger(pubkey);
    let check = || start_check(gate.as_ref(), &pubkey_bytes, duty, detected);
    if let Some(refusal) = check() {
        return Err(NonSlashableFailure::Refused(refusal));
    }
    #[cfg(any(test, feature = "test-utils"))]
    if let Some(barrier) = &after_check {
        barrier.after_start_check();
    }
    let sign_result =
        tokio::time::timeout(sign_timeout, signer.sign(&signing_root, &pubkey_bytes)).await;

    match sign_result {
        Err(_elapsed) => Err(NonSlashableFailure::TimedOut { after: sign_timeout }),
        Ok(Ok(sig)) => match check() {
            Some(refusal) => Err(NonSlashableFailure::Dropped(refusal)),
            None => Ok(sig),
        },
        Ok(Err(SigningError::KeyNotFound(_))) => Err(NonSlashableFailure::KeyNotFound),
        Ok(Err(e)) => Err(NonSlashableFailure::Backend(e)),
    }
}

// ── TimeoutPolicy ─────────────────────────────────────────────────────────────

/// What to do with a staged slashing-DB row when the BLS sign **times out**.
///
/// **No [`Default`] implementation** — every call site must pick a policy
/// explicitly so a new remote-backend path cannot accidentally inherit
/// discard-on-timeout (a double-sign hazard).
///
/// # When this policy is applied
///
/// - **Timeout** (`tokio::time::timeout` elapses).
/// - **Ambiguous non-timeout signer errors** (`RemoteSignerError`,
///   `InvalidRemoteSignature`, …) — remote may already have signed. Under
///   [`TimeoutPolicy::RetainStagedRow`] these leave the reserved row committed.
///
/// Unambiguous no-signature errors reconcile under both policies (`KeyNotFound`,
/// `LocalRejected`, `UnsupportedSigningType`, `UnsupportedDuty`). A failed
/// delete retains.
///
/// # Error surface on retain
///
/// After a successful retain-commit the core still returns
/// [`SigningGateError::SigningFailed`] (e.g. `"signer timed out"`). That does
/// **not** mean the row was discarded — see that variant’s docs. Callers must
/// not treat timeout / remote error as “slot free.”
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutPolicy {
    /// In-process backend: dropping the timed-out future is treated as “no
    /// signature produced.” Production `reserve_then_sign` **reconciles** the
    /// reserved row (a failed delete retains). Only sound when the backend
    /// cannot complete a durable slashable sign after the client future is
    /// dropped (pure in-process BLS). See [`SigningGateError::SigningFailed`].
    DiscardStagedRow,
    /// Remote / unknown backend: the signer may already have signed when the
    /// timeout fires. Leave the already-committed reserved row so a conflicting
    /// retry is impossible; the caller receives `SigningFailed("signer timed
    /// out")` with **history retained**. See [`SigningGateError::SigningFailed`].
    RetainStagedRow,
}

/// How [`sign_slashable`] obtains [`TimeoutPolicy`].
///
/// Prefer [`TimeoutPolicySource::ResolveUnderLock`] on paths whose registry can
/// change concurrently (VC `SignerService` + keymanager remote import) so
/// policy is not snapshotted as InProcess while the live route becomes remote.
pub enum TimeoutPolicySource {
    /// Fixed policy chosen at the call site (gate / pure in-process backends).
    Fixed(TimeoutPolicy),
    /// Evaluated **under** the per-validator lock immediately before reserve, and
    /// re-checked immediately before BLS sign (fail-closed: Retain wins).
    ResolveUnderLock(Arc<dyn Fn() -> TimeoutPolicy + Send + Sync>),
}

impl TimeoutPolicySource {
    /// Fail-closed merge: if either side is Retain, use Retain.
    fn fail_closed_max(a: TimeoutPolicy, b: TimeoutPolicy) -> TimeoutPolicy {
        match (a, b) {
            (TimeoutPolicy::RetainStagedRow, _) | (_, TimeoutPolicy::RetainStagedRow) => {
                TimeoutPolicy::RetainStagedRow
            }
            _ => TimeoutPolicy::DiscardStagedRow,
        }
    }
}

// ── Staged row trait ──────────────────────────────────────────────────────────

/// Minimal commit/discard surface shared by [`StagedBlock`] and [`StagedAttestation`].
///
/// Superseded by `reserve_then_sign` (ADR-005); compiled only for the pre/post
/// comparison tests.
#[cfg(any(test, feature = "test-utils"))]
pub trait StagedRow {
    /// Persist the staged row (or close an idempotent re-sign txn).
    fn commit_row(self) -> Result<(), SlashingError>;
    /// Roll back the staged transaction (no phantom row).
    fn discard_row(self);
}

#[cfg(any(test, feature = "test-utils"))]
impl StagedRow for StagedBlock<'_> {
    fn commit_row(self) -> Result<(), SlashingError> {
        self.commit()
    }
    fn discard_row(self) {
        self.discard();
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl StagedRow for StagedAttestation<'_> {
    fn commit_row(self) -> Result<(), SlashingError> {
        self.commit()
    }
    fn discard_row(self) {
        self.discard();
    }
}

/// ARCH-1a compile bridge: `PubkeyScopedDb::stage_*` returns `(staged, PendingAudit)`.
/// Emit the deferred audit only after commit/discard releases the connection mutex
/// so a DB-reading tracing subscriber cannot deadlock (ADR-006 / C2).
#[cfg(any(test, feature = "test-utils"))]
impl<S: StagedRow> StagedRow for (S, PendingAudit) {
    fn commit_row(self) -> Result<(), SlashingError> {
        let result = self.0.commit_row();
        self.1.emit();
        result
    }
    fn discard_row(self) {
        self.0.discard_row();
        self.1.emit();
    }
}

// ── Sign hooks (metrics) ──────────────────────────────────────────────────────

/// Metrics / observability callbacks invoked from the slashable core.
///
/// Implemented as a trait object so the gate and (later) the VC service can
/// share the same stage/sign/commit path while recording their preferred labels.
pub trait SignHooks: Send + Sync {
    /// Stage accepted the request (EIP-3076 check passed).
    fn on_stage_safe(&self);
    /// Stage rejected the request (slashable / I/O).
    fn on_stage_blocked(&self);
    /// Wall-clock hold of the SQLite write txn in milliseconds.
    fn on_tx_hold_ms(&self, ms: f64);
    /// Successful sign + commit completed; `duration` is the full outer op time.
    fn on_success(&self, duration: Duration);
}

/// No-op hooks (tests / call sites that record metrics elsewhere).
pub struct NoopSignHooks;

impl SignHooks for NoopSignHooks {
    fn on_stage_safe(&self) {}
    fn on_stage_blocked(&self) {}
    fn on_tx_hold_ms(&self, _ms: f64) {}
    fn on_success(&self, _duration: Duration) {}
}

/// Standard RVC metric families used by `SignerService` and now by `SigningGate`.
///
/// | Family | Labels |
/// |---|---|
/// | `rvc_slashing_protection_checks_total` | `result=safe\|blocked` |
/// | `rvc_signer_slashing_tx_hold_duration_ms` | `kind=block\|attestation` |
/// | `rvc_signing_duration_seconds` | (none) |
/// | `rvc_signer_attestation_signs_total` | `status=success\|blocked` (attestation only) |
pub struct StandardSlashableHooks {
    metrics: Arc<SignerMetrics>,
    tx_kind: &'static str,
    is_attestation: bool,
}

impl StandardSlashableHooks {
    /// Hooks for block-proposal signs.
    #[must_use]
    pub fn block(metrics: Arc<SignerMetrics>) -> Self {
        Self { metrics, tx_kind: tx_hold_kind::BLOCK, is_attestation: false }
    }

    /// Hooks for attestation signs.
    #[must_use]
    pub fn attestation(metrics: Arc<SignerMetrics>) -> Self {
        Self { metrics, tx_kind: tx_hold_kind::ATTESTATION, is_attestation: true }
    }
}

impl SignHooks for StandardSlashableHooks {
    fn on_stage_safe(&self) {
        self.metrics.slashing_protection_checks.with_label_values(&[slashing_result::SAFE]).inc();
    }

    fn on_stage_blocked(&self) {
        self.metrics
            .slashing_protection_checks
            .with_label_values(&[slashing_result::BLOCKED])
            .inc();
        if self.is_attestation {
            self.metrics
                .attestation_signs
                .with_label_values(&[attestation_sign_status::BLOCKED])
                .inc();
        }
    }

    fn on_tx_hold_ms(&self, ms: f64) {
        self.metrics.slashing_tx_hold_duration_ms.with_label_values(&[self.tx_kind]).observe(ms);
    }

    fn on_success(&self, duration: Duration) {
        self.metrics
            .signing_duration_seconds
            .with_label_values(&[] as &[&str])
            .observe(duration.as_secs_f64());
        if self.is_attestation {
            self.metrics
                .attestation_signs
                .with_label_values(&[attestation_sign_status::SUCCESS])
                .inc();
        }
    }
}

// ── Session (runs on the blocking thread) ─────────────────────────────────────

/// State for finishing a staged or reserved sign inside `spawn_blocking`.
///
/// Created by [`sign_slashable`]. Production reserves through the single core
/// consumer. Tests may still call `stage_then_sign` directly (compiled only for
/// tests and `test-utils`; retained for pre/post comparison).
pub struct SlashableSignSession {
    handle: tokio::runtime::Handle,
    signer: Arc<dyn Signer>,
    pubkey_bytes: [u8; 48],
    pubkey_hex: String,
    signing_root: Root,
    sign_timeout: Duration,
    /// Mutable so a fail-closed recheck immediately before sign can upgrade
    /// Discard → Retain (SEC-1 concurrent remote import).
    policy: TimeoutPolicy,
    /// When present, re-evaluated immediately before BLS sign; Retain wins.
    policy_recheck: Option<Arc<dyn Fn() -> TimeoutPolicy + Send + Sync>>,
    hooks: Arc<dyn SignHooks>,
    /// The reserve hold and the backend rejections, which `hooks` does not see.
    metrics: Arc<SignerMetrics>,
    op_name: &'static str,
    /// Used by [`Self::reserve_then_sign`] to build [`PubkeyScopedDb`] for
    /// `reconcile_unsigned` (C2 / ARCH-5g). Unused by `stage_then_sign`.
    slashing_db: Arc<SlashingDb>,
    /// Audit CN for scoped compensate (gate: caller mTLS CN; VC: `"local-vc"`).
    client_cn: String,
    /// Genesis validators root for the scoped handle (M-6 pin; unused by delete).
    gvr: Root,
    /// Resolved fork when the caller knows it; `None` → version label `unknown`.
    fork_name: Option<ForkName>,
    /// Re-checked after the slashing-DB reservation and before the BLS call.
    enablement: Arc<dyn SigningEnablement>,
    /// The caller task's beacon admission, captured right after the
    /// under-lock check (task-locals are not readable on the blocking
    /// thread). Re-checked after the doppelganger check, before BLS.
    admission: crate::CapturedAdmission,
    /// Duty `admission` is checked for.
    duty: doppelganger::SigningDuty,
    /// The VC store gate. With `None` (`SigningGate`, or a `SignerService`
    /// with no store gate), the sign-start check reads only the detection
    /// latch.
    store: Option<crate::StoreGate>,
}

impl SlashableSignSession {
    /// Build a session from `tests/` (separate crate; fields stay private).
    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn for_tests(
        handle: tokio::runtime::Handle,
        signer: Arc<dyn Signer>,
        pubkey: &PublicKey,
        signing_root: Root,
        sign_timeout: Duration,
        policy: TimeoutPolicy,
        policy_recheck: Option<Arc<dyn Fn() -> TimeoutPolicy + Send + Sync>>,
        slashing_db: Arc<SlashingDb>,
        hooks: Arc<dyn SignHooks>,
        metrics: Arc<SignerMetrics>,
        op_name: &'static str,
    ) -> Self {
        let pubkey_bytes = pubkey.to_bytes();
        Self {
            handle,
            signer,
            pubkey_bytes,
            pubkey_hex: hex::encode(pubkey_bytes),
            signing_root,
            sign_timeout,
            policy,
            policy_recheck,
            hooks,
            metrics,
            op_name,
            slashing_db,
            // Tests that pass a raw db still reconcile via a scoped handle.
            client_cn: "test".to_string(),
            gvr: [0u8; 32],
            fork_name: None,
            enablement: Arc::new(crate::AlwaysEnabled),
            admission: crate::CapturedAdmission::Missing { revokes: false },
            duty: doppelganger::SigningDuty::Block,
            store: None,
        }
    }

    /// Run `stage`, then sign with timeout, then commit/discard per [`TimeoutPolicy`].
    ///
    /// `stage` is invoked on this blocking thread and must return a staged guard
    /// that lives only for the duration of this call (the `!Send` constraint).
    /// Superseded by [`Self::reserve_then_sign`] (ADR-005); compiled only for the
    /// pre/post comparison tests.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn stage_then_sign<S, F>(mut self, stage: F) -> Result<Vec<u8>, SigningGateError>
    where
        S: StagedRow,
        F: FnOnce() -> Result<S, SlashingError>,
    {
        let tx_start = Instant::now();
        let staged = match stage() {
            Ok(s) => {
                self.hooks.on_stage_safe();
                s
            }
            Err(e) => {
                self.hooks.on_stage_blocked();
                self.hooks.on_tx_hold_ms(tx_start.elapsed().as_secs_f64() * 1000.0);
                return Err(SigningGateError::SlashingBlocked(e));
            }
        };

        // SEC-1: re-resolve policy immediately before contacting the backend so a
        // concurrent remote import after lock acquisition still fail-closes.
        if let Some(ref recheck) = self.policy_recheck {
            self.policy = TimeoutPolicySource::fail_closed_max(self.policy, recheck());
        }

        let sign_result = self.handle.block_on(tokio::time::timeout(
            self.sign_timeout,
            self.signer.sign(&self.signing_root, &self.pubkey_bytes),
        ));
        let tx_hold_ms = tx_start.elapsed().as_secs_f64() * 1000.0;

        match sign_result {
            // Timeout — policy decides discard vs retain/commit.
            Err(_elapsed) => self.finish_timeout(staged, tx_hold_ms),

            // Sign succeeded — commit the staged row.
            Ok(Ok(sig)) => match staged.commit_row() {
                Ok(()) => {
                    self.hooks.on_tx_hold_ms(tx_hold_ms);
                    Ok(sig.to_bytes().to_vec())
                }
                Err(e) => {
                    error!(
                        pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                        op = self.op_name,
                        error = %e,
                        "sign_slashable: commit failed after successful sign"
                    );
                    self.hooks.on_tx_hold_ms(tx_hold_ms);
                    Err(SigningGateError::CommitFailed {
                        signing_root: self.signing_root,
                        source: e,
                    })
                }
            },

            // Unambiguous no-signature outcomes — always discard (local-safe).
            Ok(Err(e)) if e.is_unambiguous_no_signature() => {
                self.record_backend_rejection(&e);
                staged.discard_row();
                self.hooks.on_tx_hold_ms(tx_hold_ms);
                match e {
                    SigningError::KeyNotFound(_) => {
                        warn!(
                            pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                            op = self.op_name,
                            "sign_slashable: key not found; staged row discarded"
                        );
                        Err(SigningGateError::KeyNotFound)
                    }
                    other => {
                        warn!(
                            pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                            op = self.op_name,
                            error = %other,
                            "sign_slashable: local/no-remote-contact error; staged row discarded"
                        );
                        Err(SigningGateError::SigningFailed(other.to_string()))
                    }
                }
            }

            // Ambiguous signer errors — policy decides discard vs retain.
            // Remote may already have signed (transport/HTTP after possible sign).
            Ok(Err(e)) => {
                self.record_backend_rejection(&e);
                self.finish_ambiguous_error(staged, tx_hold_ms, e)
            }
        }
    }

    fn blocked_by_doppelganger(&self) -> bool {
        match PublicKey::from_bytes(&self.pubkey_bytes) {
            Ok(pk) => self.enablement.blocked_by_doppelganger(&pk),
            // Invalid bytes are not a key we can prove is clear.
            Err(_) => true,
        }
    }

    /// Reserve (commit) a history row, then sign, then dispatch on architecture §5.3.
    ///
    /// Sibling of `stage_then_sign` (ARCH-5i / ADR-005). **Not** a
    /// `StagedRow` impl (VD-5.4): `discard_row` returns `()`, which would drop
    /// the compensating-delete failure signal. Production calls this method
    /// (ARCH-5l). Compensation goes through [`PubkeyScopedDb::reconcile_unsigned`].
    ///
    /// Ordering: `reserve` → hooks → SEC-1 policy re-resolution → doppelganger
    /// → start gate (the VC: admission, store gate, admission, detection) → beacon admission
    /// → store refusal → sign → §5.3 table. A doppelganger or store refusal keeps
    /// the reserved row. An admission refusal reads doppelganger detection
    /// again first: a detection that landed after the doppelganger check
    /// gives that refusal. Otherwise it deletes the row this call inserted
    /// (no backend has seen the root; a re-sign inserted no row, and a failed
    /// delete keeps it) and returns
    /// [`SigningGateError::BeaconAdmissionRevoked`]. `on_tx_hold_ms` keeps the
    /// ARCH-5b window (reserve-start → sign-return, or → the admission
    /// refusal). The reserve-only series is observed at reserve return.
    /// When BLS returns a signature, the session runs the sign-start check
    /// again (`start_check`). A detection drops the signature and keeps the
    /// row (the backend has signed), with or without a store gate. With a
    /// store gate (the VC), an admission move or a store refusal does the
    /// same.
    pub fn reserve_then_sign<F>(mut self, reserve: F) -> Result<Vec<u8>, SigningGateError>
    where
        F: FnOnce() -> Result<CommittedReservation, SlashingError>,
    {
        let tx_start = Instant::now();
        let reservation = match reserve() {
            Ok(r) => {
                // End is the instant `reserve()` returned, before the histogram
                // write. Test builds keep this pair so a harness can place the
                // wait without polling the histogram.
                let reserve_end = Instant::now();
                let reserve_ms =
                    reserve_end.saturating_duration_since(tx_start).as_secs_f64() * 1000.0;
                let kind_label = reservation_metric_kind(r.kind);
                self.metrics
                    .reserve_tx_hold_duration_ms
                    .with_label_values(&[kind_label])
                    .observe(reserve_ms);
                #[cfg(any(test, feature = "test-utils"))]
                if kind_label == tx_hold_kind::BLOCK {
                    record_block_reserve_interval(tx_start, reserve_end);
                }
                self.hooks.on_stage_safe();
                r
            }
            Err(e) => {
                self.hooks.on_stage_blocked();
                self.hooks.on_tx_hold_ms(tx_start.elapsed().as_secs_f64() * 1000.0);
                return Err(self.map_reserve_error(e));
            }
        };

        // SEC-1: re-resolve after reserve, immediately before contacting the backend.
        // The row is already COMMITTED. A Discard → Retain upgrade in this window
        // therefore means "retain a row that already exists" — i.e. do not
        // reconcile. That is still fail-closed. `fail_closed_max` itself is unchanged.
        if let Some(ref recheck) = self.policy_recheck {
            self.policy = TimeoutPolicySource::fail_closed_max(self.policy, recheck());
        }

        // The row is committed. This check is the admission boundary for a
        // slashable sign that has not called BLS. It is not atomic with the
        // backend: detection can land after it passes, and a BLS call that
        // has already started still finishes inside the sign timeout. The
        // sign-start check reads detection again before BLS and drops the
        // signature when detection landed during BLS. If
        // detection has closed signing, do not call BLS. Leave the row so a
        // later process cannot sign this duty. Delete quiesce is not this
        // check: a sign that already passed `is_signing_enabled` still signs
        // when only the quiesce registry closed.
        if self.blocked_by_doppelganger() {
            return Err(self.doppelganger_refusal_after_reserve());
        }

        let admission = &self.admission;
        let gate = self.store.as_ref().map(|store| StartGate { store, admission });
        let detected = || self.blocked_by_doppelganger();
        let refusal =
            gate.as_ref().and_then(|gate| gate.refusal(&self.pubkey_bytes, self.duty, detected));
        // The admission check before BLS, after the store read of the start gate (the VC).
        // No backend has seen the root, so the row this call inserted is deleted.
        if refusal == Some(StartRefusal::AdmissionRevoked)
            || crate::admission_revoked_by(&self.admission, self.duty)
        {
            // A detection that landed after the doppelganger check above
            // still wins here: keep the row, as that check does.
            if self.blocked_by_doppelganger() {
                return Err(self.doppelganger_refusal_after_reserve());
            }
            let reconcile =
                reconcile_outcome_label(&self.reconcile_reservation_outcome(&reservation));
            self.hooks.on_tx_hold_ms(tx_start.elapsed().as_secs_f64() * 1000.0);
            warn!(
                pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                op = self.op_name,
                reconcile,
                "reserve_then_sign: beacon node admission revoked after reserve, before BLS"
            );
            return Err(SigningGateError::BeaconAdmissionRevoked);
        }

        // Then a detection or a store refusal of the start check. Both keep
        // the row, and the WARN names the cause. The admission check above
        // has returned for an admission refusal.
        match refusal {
            Some(StartRefusal::Detected) => {
                return Err(self.doppelganger_refusal_after_reserve());
            }
            Some(StartRefusal::StoreRefused) => {
                warn!(
                    pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                    op = self.op_name,
                    "reserve_then_sign: the validator store refused the key after the signer reserved the row, before BLS"
                );
                return Err(SigningGateError::BlockedByDoppelganger);
            }
            Some(StartRefusal::AdmissionRevoked) | None => {}
        }

        let sign_result = self.handle.block_on(tokio::time::timeout(
            self.sign_timeout,
            self.signer.sign(&self.signing_root, &self.pubkey_bytes),
        ));
        // ARCH-5b: existing series keeps stage/reserve-start → sign-return.
        let tx_hold_ms = tx_start.elapsed().as_secs_f64() * 1000.0;

        match sign_result {
            Err(_elapsed) => self.finish_reserve_timeout(reservation, tx_hold_ms),

            // Sign succeeded — the row is already committed; nothing to persist.
            Ok(Ok(sig)) => {
                self.hooks.on_tx_hold_ms(tx_hold_ms);
                let refusal = start_check(gate.as_ref(), &self.pubkey_bytes, self.duty, || {
                    self.blocked_by_doppelganger()
                });
                if let Some(refusal) = refusal {
                    warn!(
                        pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                        op = self.op_name,
                        refusal = %refusal,
                        error = %refusal.error(),
                        "reserve_then_sign: the signer dropped the signature after BLS and kept the reserved row"
                    );
                    return Err(refusal.error());
                }
                Ok(sig.to_bytes().to_vec())
            }

            // VD-5.3: `is_unambiguous_no_signature` lives on `crypto::SigningError`,
            // not `SignerError`. `e` here is that type (bound by `Signer::sign`).
            Ok(Err(e)) if e.is_unambiguous_no_signature() => {
                self.record_backend_rejection(&e);
                let reconciled = self.reconcile_reservation(&reservation);
                self.hooks.on_tx_hold_ms(tx_hold_ms);
                match e {
                    SigningError::KeyNotFound(_) => {
                        if reconciled {
                            warn!(
                                pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                                op = self.op_name,
                                "reserve_then_sign: key not found; reconciled reserved row"
                            );
                        }
                        Err(SigningGateError::KeyNotFound)
                    }
                    other => {
                        if reconciled {
                            warn!(
                                pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                                op = self.op_name,
                                error = %other,
                                "reserve_then_sign: local/no-remote-contact error; reconciled reserved row"
                            );
                        }
                        Err(SigningGateError::SigningFailed(other.to_string()))
                    }
                }
            }

            Ok(Err(e)) => {
                self.record_backend_rejection(&e);
                self.finish_reserve_ambiguous(reservation, tx_hold_ms, e)
            }
        }
    }

    fn record_backend_rejection(&self, err: &SigningError) {
        self.metrics.record_signing_error(
            err,
            sign_type_from_op_name(self.op_name),
            version_label(self.fork_name),
        );
    }

    fn map_reserve_error(&self, err: SlashingError) -> SigningGateError {
        if err.is_reserve_commit_failure() {
            SigningGateError::CommitFailed { signing_root: self.signing_root, source: err }
        } else {
            SigningGateError::SlashingBlocked(err)
        }
    }

    /// Doppelganger refusal after the reservation: one WARN, and the row stays.
    fn doppelganger_refusal_after_reserve(&self) -> SigningGateError {
        warn!(
            pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
            op = self.op_name,
            "sign_slashable: blocked by doppelganger gate after reserve, before BLS"
        );
        SigningGateError::BlockedByDoppelganger
    }

    /// `false` on Failed so a follow-up log cannot claim the row was removed.
    fn reconcile_reservation(&self, reservation: &CommittedReservation) -> bool {
        !matches!(self.reconcile_reservation_outcome(reservation), ReconcileOutcome::Failed(_))
    }

    fn reconcile_reservation_outcome(
        &self,
        reservation: &CommittedReservation,
    ) -> ReconcileOutcome {
        let scoped =
            PubkeyScopedDb::new(Arc::clone(&self.slashing_db), self.client_cn.clone(), self.gvr);
        let outcome = scoped.reconcile_unsigned(reservation);
        if let ReconcileOutcome::Failed(ref e) = outcome {
            error!(
                pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                op = self.op_name,
                error = %e,
                "reserve_then_sign: compensating delete failed; reserved row retained (C1)"
            );
        }
        outcome
    }

    fn finish_reserve_timeout(
        self,
        reservation: CommittedReservation,
        tx_hold_ms: f64,
    ) -> Result<Vec<u8>, SigningGateError> {
        match self.policy {
            TimeoutPolicy::DiscardStagedRow => {
                let reconciled = self.reconcile_reservation(&reservation);
                self.hooks.on_tx_hold_ms(tx_hold_ms);
                if reconciled {
                    error!(
                        pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                        op = self.op_name,
                        timeout_secs = self.sign_timeout.as_secs_f64(),
                        "reserve_then_sign: signer timed out; reserved row reconciled"
                    );
                }
                Err(SigningGateError::SigningFailed("signer timed out".to_string()))
            }
            TimeoutPolicy::RetainStagedRow => {
                self.hooks.on_tx_hold_ms(tx_hold_ms);
                error!(
                    pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                    op = self.op_name,
                    timeout_secs = self.sign_timeout.as_secs_f64(),
                    "reserve_then_sign: signer timed out; reserved row retained"
                );
                Err(SigningGateError::SigningFailed("signer timed out".to_string()))
            }
        }
    }

    fn finish_reserve_ambiguous(
        self,
        reservation: CommittedReservation,
        tx_hold_ms: f64,
        err: SigningError,
    ) -> Result<Vec<u8>, SigningGateError> {
        match self.policy {
            TimeoutPolicy::DiscardStagedRow => {
                let reconciled = self.reconcile_reservation(&reservation);
                self.hooks.on_tx_hold_ms(tx_hold_ms);
                if reconciled {
                    error!(
                        pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                        op = self.op_name,
                        error = %err,
                        "reserve_then_sign: signer error; reserved row reconciled"
                    );
                }
                Err(SigningGateError::SigningFailed(err.to_string()))
            }
            TimeoutPolicy::RetainStagedRow => {
                self.hooks.on_tx_hold_ms(tx_hold_ms);
                error!(
                    pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                    op = self.op_name,
                    "reserve_then_sign: signer error; reserved row retained"
                );
                Err(SigningGateError::SigningFailed(err.to_string()))
            }
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn finish_timeout<S: StagedRow>(
        self,
        staged: S,
        tx_hold_ms: f64,
    ) -> Result<Vec<u8>, SigningGateError> {
        match self.policy {
            TimeoutPolicy::DiscardStagedRow => {
                staged.discard_row();
                self.hooks.on_tx_hold_ms(tx_hold_ms);
                error!(
                    pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                    op = self.op_name,
                    timeout_secs = self.sign_timeout.as_secs_f64(),
                    "sign_slashable: signer timed out; staged row discarded"
                );
                Err(SigningGateError::SigningFailed("signer timed out".to_string()))
            }
            TimeoutPolicy::RetainStagedRow => {
                // Fail-closed for remote backends: keep history so a conflicting
                // retry cannot pass stage. Same-root re-sign remains an EIP-3076 path.
                // Error is still SigningFailed — docs on that variant note retained history.
                self.retain_staged_row(
                    staged,
                    tx_hold_ms,
                    "signer timed out",
                    "sign_slashable: signer timed out; staged row retained (committed)",
                    true,
                )
            }
        }
    }

    /// Ambiguous non-timeout signer failure: discard or retain per policy.
    #[cfg(any(test, feature = "test-utils"))]
    fn finish_ambiguous_error<S: StagedRow>(
        self,
        staged: S,
        tx_hold_ms: f64,
        err: SigningError,
    ) -> Result<Vec<u8>, SigningGateError> {
        match self.policy {
            TimeoutPolicy::DiscardStagedRow => {
                staged.discard_row();
                self.hooks.on_tx_hold_ms(tx_hold_ms);
                error!(
                    pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                    op = self.op_name,
                    error = %err,
                    "sign_slashable: signer error; staged row discarded"
                );
                Err(SigningGateError::SigningFailed(err.to_string()))
            }
            TimeoutPolicy::RetainStagedRow => {
                // Fail-closed: remote may already have signed. Do not claim "discarded".
                let msg = err.to_string();
                self.retain_staged_row(
                    staged,
                    tx_hold_ms,
                    &msg,
                    "sign_slashable: signer error; staged row retained (committed)",
                    false,
                )
            }
        }
    }

    /// Commit staged row then return `SigningFailed` (history retained, not discarded).
    #[cfg(any(test, feature = "test-utils"))]
    fn retain_staged_row<S: StagedRow>(
        self,
        staged: S,
        tx_hold_ms: f64,
        failed_msg: &str,
        retain_log: &str,
        is_timeout: bool,
    ) -> Result<Vec<u8>, SigningGateError> {
        if let Err(e) = staged.commit_row() {
            error!(
                pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                op = self.op_name,
                error = %e,
                "sign_slashable: retain commit failed"
            );
            self.hooks.on_tx_hold_ms(tx_hold_ms);
            return Err(SigningGateError::CommitFailed {
                signing_root: self.signing_root,
                source: e,
            });
        }
        self.hooks.on_tx_hold_ms(tx_hold_ms);
        if is_timeout {
            error!(
                pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                op = self.op_name,
                timeout_secs = self.sign_timeout.as_secs_f64(),
                "{retain_log}"
            );
        } else {
            error!(
                pubkey = %TruncatedPubkey::new(&self.pubkey_hex),
                op = self.op_name,
                "{retain_log}"
            );
        }
        // History committed — not discarded. See SigningFailed rustdoc (S1).
        Err(SigningGateError::SigningFailed(failed_msg.to_string()))
    }
}

// ── Public core entry ─────────────────────────────────────────────────────────

/// Which slashable duty to reserve inside [`sign_slashable`].
///
/// Call sites pass this data instead of a `body` closure so the switchover
/// flips one production consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlashableKind {
    /// Beacon block proposal at `slot`.
    Block {
        /// Proposal slot.
        slot: u64,
    },
    /// Attestation covering `[source_epoch, target_epoch]`.
    Attestation {
        /// Source checkpoint epoch.
        source_epoch: u64,
        /// Target checkpoint epoch.
        target_epoch: u64,
    },
}

impl SlashableKind {
    fn duty_label(self) -> &'static str {
        match self {
            Self::Block { .. } => "block",
            Self::Attestation { .. } => "attestation",
        }
    }

    pub(crate) fn signing_duty(self) -> doppelganger::SigningDuty {
        match self {
            Self::Block { .. } => doppelganger::SigningDuty::Block,
            Self::Attestation { .. } => doppelganger::SigningDuty::Attestation,
        }
    }
}

/// 1-in-N rate for the attestation-stage trace (issue 5.3).
const ATTESTATION_STAGE_TRACE_SAMPLE_N: u64 = 16;
static ATTESTATION_STAGE_TRACE_CTR: AtomicU64 = AtomicU64::new(0);

/// Inputs for [`sign_slashable`] (bundled to keep the call surface explicit).
///
/// Policy is required with **no default** — every call site must choose
/// [`TimeoutPolicySource`] deliberately (fixed or resolve-under-lock).
/// Reserve inputs are data (`slashing_db` / `client_cn` / `gvr` / [`SlashableKind`]),
/// not a caller-supplied `body` closure (ARCH-5d).
pub struct SignSlashableRequest<'a> {
    pub locks: &'a ValidatorLockMap,
    pub pubkey: &'a PublicKey,
    pub enablement: Arc<dyn SigningEnablement>,
    pub signer: Arc<dyn Signer>,
    pub signing_root: Root,
    pub sign_timeout: Duration,
    /// Explicit policy source — no `Default` (see [`TimeoutPolicy`] / [`TimeoutPolicySource`]).
    pub policy: TimeoutPolicySource,
    pub hooks: Arc<dyn SignHooks>,
    /// Handles for the reserve hold and for the backend rejections.
    pub metrics: Arc<SignerMetrics>,
    pub op_name: &'static str,
    /// Slashing DB used to build `PubkeyScopedDb` on the blocking thread.
    pub slashing_db: Arc<SlashingDb>,
    /// Audit CN recorded by `PubkeyScopedDb` (gate: caller mTLS CN; VC: `"local-vc"`).
    pub client_cn: String,
    /// Genesis validators root for the M-6 pin.
    pub gvr: Root,
    /// Block vs attestation reserve parameters.
    pub kind: SlashableKind,
    /// Resolved fork when known (VC path). Gate callers pass `None`.
    pub fork_name: Option<ForkName>,
    /// Park after the under-lock enablement and admission checks and before reserve.
    ///
    /// `None` in every production call. The field itself is compiled out of
    /// builds that do not enable `test-utils` (and are not this crate's tests).
    #[cfg(any(test, feature = "test-utils"))]
    pub pre_reserve_barrier: Option<Arc<dyn PreReserveBarrier>>,
}

/// Test-only park on the slashable path, between the under-lock enablement
/// and admission re-checks and reserve.
///
/// Present only under `cfg(test)` or `rvc-signer`'s `test-utils` feature so a
/// release build of `rvc-bin` does not contain it. `None` does not park.
#[cfg(any(test, feature = "test-utils"))]
#[async_trait::async_trait]
pub trait PreReserveBarrier: Send + Sync {
    /// Called while the slashable per-pubkey lock is held.
    async fn wait(&self);

    /// Non-slashable only: called on the sign task just after the sign-start
    /// check and before the backend call, with no await between them.
    fn after_start_check(&self) {}
}

/// Shared slashable-signing core.
///
/// 1. Acquire the per-validator async lock (moved into `spawn_blocking` so a
///    dropped caller cannot release it while the blocking body is still running).
/// 2. Re-check `enablement` **under the lock** (closes Safe→Detected TOCTOU),
///    then the caller task's beacon admission scope: a generation that moved
///    during the lock wait returns [`SigningGateError::BeaconAdmissionRevoked`]
///    before any reservation. That scope is then captured for step 4, on this
///    task. Test builds may then park on a pre-reserve barrier while that lock
///    is still held. The hook is compiled out unless `test` / `test-utils` is
///    on.
/// 3. Resolve [`TimeoutPolicy`] under the lock (and re-check before sign when
///    using [`TimeoutPolicySource::ResolveUnderLock`] — SEC-1).
/// 4. `spawn_blocking`: build `PubkeyScopedDb`, reserve per [`SlashableKind`],
///    re-check enablement, then the admission captured in step 2, after that
///    reservation and before the BLS call, then
///    [`SlashableSignSession::reserve_then_sign`] signs with timeout and
///    reconciles per policy. A doppelganger refusal after reserve leaves the
///    committed row, also when detection lands just before the admission
///    refusal. An admission refusal deletes the row this call inserted, if
///    any (a failed delete keeps it).
///
/// # Errors
///
/// Propagates [`SigningGateError`] variants from enablement, reserve, sign,
/// and join failures. A failed compensating delete is not an error of its
/// own: `reconcile_unsigned` logs an ERROR and keeps the row, and the refusal
/// or signing error that started the delete is returned. Returns
/// [`SigningGateError::BeaconAdmissionRevoked`] when the admission check in
/// step 2 or step 4 refuses. On success, records `hooks.on_success` with
/// the full wall-clock duration of the operation.
pub async fn sign_slashable(req: SignSlashableRequest<'_>) -> Result<Vec<u8>, SigningGateError> {
    sign_slashable_with_store_gate(req, None).await
}

/// [`sign_slashable`] with the VC store gate in step 4: after the reservation,
/// the start gate reads it before the admission check and BLS, and again when
/// BLS returns. `SigningGate` passes `None`: then the check when BLS returns
/// reads only the doppelganger detection latch, and a detection drops the
/// signature and keeps the row.
pub(crate) async fn sign_slashable_with_store_gate(
    req: SignSlashableRequest<'_>,
    store: Option<crate::StoreGate>,
) -> Result<Vec<u8>, SigningGateError> {
    let kind = req.kind;
    let span = tracing::Span::current();
    sign_slashable_with_body(req, store, move |session| {
        let _enter = span.enter();
        reserve_then_sign_duty(session, kind)
    })
    .await
}

/// Sole production `reserve_then_sign` consumer (ARCH-5l).
fn reserve_then_sign_duty(
    session: SlashableSignSession,
    kind: SlashableKind,
) -> Result<Vec<u8>, SigningGateError> {
    emit_stage_trace(kind);
    let pubkey_hex = session.pubkey_hex.clone();
    let signing_root = session.signing_root;
    let scoped = PubkeyScopedDb::new(
        Arc::clone(&session.slashing_db),
        session.client_cn.clone(),
        session.gvr,
    );
    session.reserve_then_sign(|| match kind {
        SlashableKind::Block { slot } => scoped
            .reserve_block(&pubkey_hex, slot, Some(hex::encode(signing_root)))
            .map_err(|e| log_stage_rejected(&pubkey_hex, kind, e)),
        SlashableKind::Attestation { source_epoch, target_epoch } => scoped
            .reserve_attestation(
                &pubkey_hex,
                source_epoch,
                target_epoch,
                Some(hex::encode(signing_root)),
            )
            .map_err(|e| log_stage_rejected(&pubkey_hex, kind, e)),
    })
}

fn emit_stage_trace(kind: SlashableKind) {
    match kind {
        SlashableKind::Attestation { .. } => {
            if tracing::enabled!(tracing::Level::TRACE)
                && observability::logging::should_log_sampled(
                    &ATTESTATION_STAGE_TRACE_CTR,
                    ATTESTATION_STAGE_TRACE_SAMPLE_N,
                )
            {
                tracing::trace!(
                    "reserving attestation slashing-protection record on blocking thread (sampled 1-in-{ATTESTATION_STAGE_TRACE_SAMPLE_N})"
                );
            }
        }
        SlashableKind::Block { .. } => {
            tracing::trace!("reserving block slashing-protection record on blocking thread");
        }
    }
}

/// Block-reserve `[start, end]` pairs from [`SlashableSignSession::reserve_then_sign`].
///
/// `start` is the instant before `reserve()`. `end` is the instant it returns.
/// Attestation reserves are not stored. Production builds omit the log.
#[cfg(any(test, feature = "test-utils"))]
static BLOCK_RESERVE_INTERVALS: parking_lot::Mutex<Vec<(Instant, Instant)>> =
    parking_lot::Mutex::new(Vec::new());

#[cfg(any(test, feature = "test-utils"))]
fn record_block_reserve_interval(start: Instant, end: Instant) {
    BLOCK_RESERVE_INTERVALS.lock().push((start, end));
}

/// How many block-reserve intervals are stored.
///
/// Test-only. See [`clear_block_reserve_intervals`].
#[cfg(any(test, feature = "test-utils"))]
#[must_use]
pub fn block_reserve_interval_count() -> usize {
    BLOCK_RESERVE_INTERVALS.lock().len()
}

/// Take the stored block-reserve intervals and leave the log empty.
///
/// Test-only. Each pair is `(reserve start, reserve return)`.
#[cfg(any(test, feature = "test-utils"))]
pub fn take_block_reserve_intervals() -> Vec<(Instant, Instant)> {
    std::mem::take(&mut *BLOCK_RESERVE_INTERVALS.lock())
}

/// Drop stored block-reserve intervals.
///
/// Test-only. A harness calls this before the slot loop so an earlier test
/// in the same process cannot contribute a wait.
#[cfg(any(test, feature = "test-utils"))]
pub fn clear_block_reserve_intervals() {
    BLOCK_RESERVE_INTERVALS.lock().clear();
}

/// The `rvc_slashing_reconcile_total` outcome label of `outcome`.
fn reconcile_outcome_label(outcome: &ReconcileOutcome) -> &'static str {
    match outcome {
        ReconcileOutcome::Deleted => reconcile_outcome::DELETED,
        ReconcileOutcome::NotApplicable => reconcile_outcome::NOT_APPLICABLE,
        ReconcileOutcome::Failed(_) => reconcile_outcome::FAILED,
    }
}

fn reservation_metric_kind(kind: ReservationKind) -> &'static str {
    match kind {
        ReservationKind::Block { .. } => tx_hold_kind::BLOCK,
        ReservationKind::Attestation { .. } => tx_hold_kind::ATTESTATION,
    }
}

fn log_stage_rejected(pubkey_hex: &str, kind: SlashableKind, err: SlashingError) -> SlashingError {
    match kind {
        SlashableKind::Block { slot } => {
            error!(
                pubkey = %TruncatedPubkey::new(pubkey_hex),
                duty = kind.duty_label(),
                slot,
                rejection_reason = %err,
                "slashing protection rejected duty"
            );
        }
        SlashableKind::Attestation { source_epoch, target_epoch } => {
            error!(
                pubkey = %TruncatedPubkey::new(pubkey_hex),
                duty = kind.duty_label(),
                source_epoch,
                target_epoch,
                rejection_reason = %err,
                "slashing protection rejected duty"
            );
        }
    }
    err
}

/// Lock → enablement and admission re-check → policy resolve → `spawn_blocking(body)`.
async fn sign_slashable_with_body<F>(
    req: SignSlashableRequest<'_>,
    store: Option<crate::StoreGate>,
    body: F,
) -> Result<Vec<u8>, SigningGateError>
where
    F: FnOnce(SlashableSignSession) -> Result<Vec<u8>, SigningGateError> + Send + 'static,
{
    let start = Instant::now();
    let pubkey_bytes = req.pubkey.to_bytes();
    let pubkey_hex = hex::encode(pubkey_bytes);
    let op_name = req.op_name;

    // Step 1: per-pubkey async lock.
    //
    // Moved into `spawn_blocking` so dropping the caller at
    // `spawn_blocking(...).await` cannot release it while the body still runs.
    // After reserve, SQLite is no longer the sign-span serializer (COMMIT
    // already released the connection mutex). The lock stays held until the
    // blocking body returns.
    let guard = req.locks.lock(&pubkey_bytes).await;

    // Step 2: re-check enablement, then beacon admission, under the lock
    // (SigningGate / SignerService parity). Doppelganger stays first.
    if !doppelganger::signing_allowed(req.enablement.as_ref(), req.pubkey, req.kind.signing_duty())
    {
        warn!(
            pubkey = %TruncatedPubkey::new(&pubkey_hex),
            op = op_name,
            "sign_slashable: blocked by doppelganger gate (under lock)"
        );
        return Err(SigningGateError::BlockedByDoppelganger);
    }
    // Same task-local scope the entry check read, so this can only turn a
    // hold into a refusal. No slashing row exists yet.
    if crate::beacon_admission_revoked(req.kind.signing_duty()) {
        warn!(
            pubkey = %TruncatedPubkey::new(&pubkey_hex),
            op = op_name,
            "sign_slashable: beacon node admission revoked (under lock)"
        );
        return Err(SigningGateError::BeaconAdmissionRevoked);
    }
    // On this task: the blocking thread cannot read the task-locals.
    let admission = crate::capture_admission();

    // Test-only: still holding the per-pubkey lock, after the enablement and
    // admission re-checks and before reserve. Production builds skip this entirely.
    #[cfg(any(test, feature = "test-utils"))]
    if let Some(barrier) = req.pre_reserve_barrier.clone() {
        barrier.wait().await;
    }

    // Step 3: resolve policy under the lock (SEC-1). Keep Arc recheck for pre-sign.
    let (policy, policy_recheck) = match req.policy {
        TimeoutPolicySource::Fixed(p) => (p, None),
        TimeoutPolicySource::ResolveUnderLock(f) => {
            let policy = f();
            (policy, Some(f))
        }
    };

    // Step 4: reserve → sign → reconcile inside spawn_blocking.
    let handle = tokio::runtime::Handle::current();
    let hooks_for_success = Arc::clone(&req.hooks);
    let session = SlashableSignSession {
        handle,
        signer: req.signer,
        pubkey_bytes,
        pubkey_hex: pubkey_hex.clone(),
        signing_root: req.signing_root,
        sign_timeout: req.sign_timeout,
        policy,
        policy_recheck,
        hooks: req.hooks,
        metrics: req.metrics,
        op_name,
        slashing_db: Arc::clone(&req.slashing_db),
        client_cn: req.client_cn,
        gvr: req.gvr,
        fork_name: req.fork_name,
        enablement: Arc::clone(&req.enablement),
        admission,
        duty: req.kind.signing_duty(),
        store,
    };

    let result = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        body(session)
    })
    .await
    .map_err(|e| blocking_task_failure(op_name, &pubkey_hex, &e))?;

    if result.is_ok() {
        hooks_for_success.on_success(start.elapsed());
    }
    result
}

/// Map a failed blocking sign task to `SigningFailed` with its kind and task id.
///
/// The `Display` of a panicked `JoinError` contains the panic payload, thus
/// the log and the error do not use the text of `err`.
fn blocking_task_failure(
    op_name: &str,
    pubkey_hex: &str,
    err: &tokio::task::JoinError,
) -> SigningGateError {
    let kind = if err.is_cancelled() { "cancelled" } else { "panicked" };
    let task_id = err.id();
    error!(
        pubkey = %TruncatedPubkey::new(pubkey_hex),
        op = op_name,
        task_id = %task_id,
        kind,
        "sign_slashable: blocking task did not finish"
    );
    SigningGateError::SigningFailed(format!("{op_name} task {task_id} {kind}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;
    use crypto::{KeyManager, LocalSigner, PublicKey, SecretKey, Signature, Signer, SigningError};
    use slashing::metrics::reconcile_outcome;
    use slashing::SlashingDb;

    const GVR: Root = [0xc0; 32];
    const TEST_TIMEOUT: Duration = Duration::from_millis(50);
    const SIGNER_SLEEP: Duration = Duration::from_millis(400);

    // Prefer the crate test helper (AlwaysEnabled) over a local twin.
    use crate::AlwaysEnabled;

    struct FlipEnablement {
        enabled: AtomicBool,
    }
    impl SigningEnablement for FlipEnablement {
        fn is_signing_enabled(&self, _pubkey: &PublicKey) -> bool {
            self.enabled.load(Ordering::SeqCst)
        }

        fn voluntary_exit_only(&self) -> bool {
            false
        }

        fn blocked_by_doppelganger(&self, _pubkey: &PublicKey) -> bool {
            false
        }
    }

    /// Counts hook invocations for assertions.
    struct CountingHooks {
        safe: AtomicU64,
        blocked: AtomicU64,
        tx_hold: AtomicU64,
        /// Each `on_tx_hold_ms` value, in call order.
        tx_hold_ms: parking_lot::Mutex<Vec<f64>>,
        success: AtomicU64,
    }
    impl CountingHooks {
        fn new() -> Self {
            Self {
                safe: AtomicU64::new(0),
                blocked: AtomicU64::new(0),
                tx_hold: AtomicU64::new(0),
                tx_hold_ms: parking_lot::Mutex::new(Vec::new()),
                success: AtomicU64::new(0),
            }
        }

        /// `[safe, blocked, tx_hold, success]`.
        fn counts(&self) -> [u64; 4] {
            [&self.safe, &self.blocked, &self.tx_hold, &self.success]
                .map(|c| c.load(Ordering::SeqCst))
        }
    }
    impl SignHooks for CountingHooks {
        fn on_stage_safe(&self) {
            self.safe.fetch_add(1, Ordering::SeqCst);
        }
        fn on_stage_blocked(&self) {
            self.blocked.fetch_add(1, Ordering::SeqCst);
        }
        fn on_tx_hold_ms(&self, ms: f64) {
            self.tx_hold.fetch_add(1, Ordering::SeqCst);
            self.tx_hold_ms.lock().push(ms);
        }
        fn on_success(&self, _d: Duration) {
            self.success.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct SlowSigner {
        inner: LocalSigner,
        sleep: Duration,
    }
    #[async_trait]
    impl Signer for SlowSigner {
        async fn sign(
            &self,
            signing_root: &Root,
            pubkey: &[u8; 48],
        ) -> Result<Signature, SigningError> {
            tokio::time::sleep(self.sleep).await;
            self.inner.sign(signing_root, pubkey).await
        }
        fn public_keys(&self) -> Vec<[u8; 48]> {
            self.inner.public_keys()
        }
    }

    fn make_local(sk: SecretKey) -> (PublicKey, Arc<dyn Signer>) {
        let pubkey = sk.public_key();
        let mut km = KeyManager::new();
        km.insert(sk);
        (pubkey, Arc::new(LocalSigner::new(km)) as Arc<dyn Signer>)
    }

    fn make_slow(sk: SecretKey, sleep: Duration) -> (PublicKey, Arc<dyn Signer>) {
        let pubkey = sk.public_key();
        let mut km = KeyManager::new();
        km.insert(sk);
        let slow = SlowSigner { inner: LocalSigner::new(km), sleep };
        (pubkey, Arc::new(slow) as Arc<dyn Signer>)
    }

    /// RED→GREEN: retain policy must keep a staged row after sign timeout.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_core_retain_policy_keeps_staged_row_on_timeout() {
        let sk = SecretKey::generate();
        let (pubkey, signer) = make_slow(sk, SIGNER_SLEEP);
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
        let locks = ValidatorLockMap::new();
        let hooks = Arc::new(NoopSignHooks);
        let signing_root: Root = [0x11; 32];

        let result = sign_slashable(SignSlashableRequest {
            locks: &locks,
            pubkey: &pubkey,
            enablement: Arc::new(AlwaysEnabled),
            signer,
            signing_root,
            sign_timeout: TEST_TIMEOUT,
            policy: TimeoutPolicySource::Fixed(TimeoutPolicy::RetainStagedRow),
            hooks,
            metrics: Arc::new(SignerMetrics::for_test()),
            op_name: "test_retain",
            slashing_db: Arc::clone(&db),
            client_cn: "test".into(),
            gvr: GVR,
            kind: SlashableKind::Block { slot: 7 },
            fork_name: None,
            #[cfg(any(test, feature = "test-utils"))]
            pre_reserve_barrier: None,
        })
        .await;

        assert!(
            matches!(result, Err(SigningGateError::SigningFailed(ref m)) if m.contains("timed out")),
            "expected timeout error, got {result:?}"
        );
        let blocks = db.get_blocks(&pubkey_hex).expect("get_blocks");
        assert_eq!(
            blocks.len(),
            1,
            "RetainStagedRow must commit the staged row on timeout; found {blocks:?}"
        );
        assert_eq!(blocks[0].slot, 7);
    }

    /// Backend that fails with a remote transport error (S2 ambiguous failure).
    struct RemoteFailSigner;
    #[async_trait]
    impl Signer for RemoteFailSigner {
        async fn sign(
            &self,
            _signing_root: &Root,
            _pubkey: &[u8; 48],
        ) -> Result<Signature, SigningError> {
            Err(SigningError::RemoteSignerError("http 502 after possible sign".into()))
        }
        fn public_keys(&self) -> Vec<[u8; 48]> {
            vec![]
        }
    }

    /// LocalRejected always discards even under Retain (MAJOR-2 / no remote I/O).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_core_local_rejected_always_discards_under_retain() {
        let sk = SecretKey::generate();
        let pubkey = sk.public_key();
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
        let locks = ValidatorLockMap::new();
        let hooks = Arc::new(NoopSignHooks);
        let signing_root: Root = [0x55; 32];

        struct LocalReject;
        #[async_trait]
        impl Signer for LocalReject {
            async fn sign(
                &self,
                _signing_root: &Root,
                _pubkey: &[u8; 48],
            ) -> Result<Signature, SigningError> {
                Err(SigningError::LocalRejected("gRPC raw-root".into()))
            }
            fn public_keys(&self) -> Vec<[u8; 48]> {
                vec![]
            }
        }
        let signer: Arc<dyn Signer> = Arc::new(LocalReject);

        let result = sign_slashable(SignSlashableRequest {
            locks: &locks,
            pubkey: &pubkey,
            enablement: Arc::new(AlwaysEnabled),
            signer,
            signing_root,
            sign_timeout: Duration::from_secs(4),
            policy: TimeoutPolicySource::Fixed(TimeoutPolicy::RetainStagedRow),
            hooks,
            metrics: Arc::new(SignerMetrics::for_test()),
            op_name: "test_local_rejected",
            slashing_db: Arc::clone(&db),
            client_cn: "test".into(),
            gvr: GVR,
            kind: SlashableKind::Block { slot: 15 },
            fork_name: None,
            #[cfg(any(test, feature = "test-utils"))]
            pre_reserve_barrier: None,
        })
        .await;

        assert!(
            matches!(result, Err(SigningGateError::SigningFailed(_))),
            "expected SigningFailed, got {result:?}"
        );
        let blocks = db.get_blocks(&pubkey_hex).expect("get_blocks");
        assert!(blocks.is_empty(), "LocalRejected must discard under Retain; found {blocks:?}");
    }

    /// Retain policy must commit on ambiguous non-timeout remote errors (S2).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_core_retain_policy_keeps_staged_row_on_remote_error() {
        let sk = SecretKey::generate();
        let pubkey = sk.public_key();
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
        let locks = ValidatorLockMap::new();
        let hooks = Arc::new(NoopSignHooks);
        let signing_root: Root = [0x44; 32];
        let signer: Arc<dyn Signer> = Arc::new(RemoteFailSigner);

        let result = sign_slashable(SignSlashableRequest {
            locks: &locks,
            pubkey: &pubkey,
            enablement: Arc::new(AlwaysEnabled),
            signer,
            signing_root,
            sign_timeout: Duration::from_secs(4),
            policy: TimeoutPolicySource::Fixed(TimeoutPolicy::RetainStagedRow),
            hooks,
            metrics: Arc::new(SignerMetrics::for_test()),
            op_name: "test_retain_remote_err",
            slashing_db: Arc::clone(&db),
            client_cn: "test".into(),
            gvr: GVR,
            kind: SlashableKind::Block { slot: 13 },
            fork_name: None,
            #[cfg(any(test, feature = "test-utils"))]
            pre_reserve_barrier: None,
        })
        .await;

        assert!(
            matches!(result, Err(SigningGateError::SigningFailed(_))),
            "expected SigningFailed, got {result:?}"
        );
        // Error text must not claim the row was discarded (S1 residual).
        if let Err(SigningGateError::SigningFailed(ref m)) = result {
            assert!(
                !m.to_lowercase().contains("discard"),
                "retain path must not surface 'discarded' in error: {m}"
            );
        }
        let blocks = db.get_blocks(&pubkey_hex).expect("get_blocks");
        assert_eq!(
            blocks.len(),
            1,
            "RetainStagedRow must commit on ambiguous remote error; found {blocks:?}"
        );
    }

    /// Discard policy rolls back the staged row on timeout (gate parity).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_core_discard_policy_rolls_back_staged_row_on_timeout() {
        let sk = SecretKey::generate();
        let (pubkey, signer) = make_slow(sk, SIGNER_SLEEP);
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
        let locks = ValidatorLockMap::new();
        let hooks = Arc::new(NoopSignHooks);
        let signing_root: Root = [0x22; 32];

        let result = sign_slashable(SignSlashableRequest {
            locks: &locks,
            pubkey: &pubkey,
            enablement: Arc::new(AlwaysEnabled),
            signer,
            signing_root,
            sign_timeout: TEST_TIMEOUT,
            policy: TimeoutPolicySource::Fixed(TimeoutPolicy::DiscardStagedRow),
            hooks,
            metrics: Arc::new(SignerMetrics::for_test()),
            op_name: "test_discard",
            slashing_db: Arc::clone(&db),
            client_cn: "test".into(),
            gvr: GVR,
            kind: SlashableKind::Block { slot: 9 },
            fork_name: None,
            #[cfg(any(test, feature = "test-utils"))]
            pre_reserve_barrier: None,
        })
        .await;

        assert!(
            matches!(result, Err(SigningGateError::SigningFailed(ref m)) if m.contains("timed out")),
            "expected timeout error, got {result:?}"
        );
        let blocks = db.get_blocks(&pubkey_hex).expect("get_blocks");
        assert!(
            blocks.is_empty(),
            "DiscardStagedRow must leave no row on timeout; found {blocks:?}"
        );
    }

    /// Happy path records stage-safe + tx-hold + success hooks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_core_hooks_on_success() {
        let sk = SecretKey::generate();
        let (pubkey, signer) = make_local(sk);
        let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
        let locks = ValidatorLockMap::new();
        let hooks = Arc::new(CountingHooks::new());
        let signing_root: Root = [0x33; 32];

        let hooks_c = Arc::clone(&hooks);
        let result = sign_slashable(SignSlashableRequest {
            locks: &locks,
            pubkey: &pubkey,
            enablement: Arc::new(AlwaysEnabled),
            signer,
            signing_root,
            sign_timeout: Duration::from_secs(4),
            policy: TimeoutPolicySource::Fixed(TimeoutPolicy::DiscardStagedRow),
            hooks: hooks_c,
            metrics: Arc::new(SignerMetrics::for_test()),
            op_name: "test_hooks",
            slashing_db: Arc::clone(&db),
            client_cn: "test".into(),
            gvr: GVR,
            kind: SlashableKind::Block { slot: 11 },
            fork_name: None,
            #[cfg(any(test, feature = "test-utils"))]
            pre_reserve_barrier: None,
        })
        .await;

        assert!(result.is_ok(), "sign must succeed: {result:?}");
        assert_eq!(hooks.safe.load(Ordering::SeqCst), 1);
        assert_eq!(hooks.blocked.load(Ordering::SeqCst), 0);
        assert_eq!(hooks.tx_hold.load(Ordering::SeqCst), 1);
        assert_eq!(hooks.success.load(Ordering::SeqCst), 1);
    }

    /// Counts `sign` calls; a refusal on the reserve path must leave it at 0.
    struct CountingSigner {
        inner: Arc<dyn Signer>,
        calls: Arc<AtomicU64>,
    }
    #[async_trait]
    impl Signer for CountingSigner {
        async fn sign(
            &self,
            signing_root: &Root,
            pubkey: &[u8; 48],
        ) -> Result<Signature, SigningError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.sign(signing_root, pubkey).await
        }
        fn public_keys(&self) -> Vec<[u8; 48]> {
            self.inner.public_keys()
        }
    }

    /// W4-S2: the evaluator's source > target refusal reaches the gate as a
    /// slashable `SlashingBlocked` (HTTP 412), before any BLS call or row.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_sign_slashable_refuses_source_above_target_as_slashing_blocked() {
        use slashing::AttestationSlashingViolation;

        let sk = SecretKey::generate();
        let (pubkey, inner) = make_local(sk);
        let sign_calls = Arc::new(AtomicU64::new(0));
        let signer: Arc<dyn Signer> =
            Arc::new(CountingSigner { inner, calls: Arc::clone(&sign_calls) });
        let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
        let locks = ValidatorLockMap::new();
        let hooks = Arc::new(CountingHooks::new());

        let err = sign_slashable(SignSlashableRequest {
            locks: &locks,
            pubkey: &pubkey,
            enablement: Arc::new(AlwaysEnabled),
            signer,
            signing_root: [0x55; 32],
            sign_timeout: Duration::from_secs(4),
            policy: TimeoutPolicySource::Fixed(TimeoutPolicy::DiscardStagedRow),
            hooks: Arc::clone(&hooks) as Arc<dyn SignHooks>,
            metrics: Arc::new(SignerMetrics::for_test()),
            op_name: "test_source_above_target",
            slashing_db: Arc::clone(&db),
            client_cn: "test".into(),
            gvr: GVR,
            kind: SlashableKind::Attestation { source_epoch: 20, target_epoch: 9 },
            fork_name: None,
            #[cfg(any(test, feature = "test-utils"))]
            pre_reserve_barrier: None,
        })
        .await
        .expect_err("source above target must be refused");

        assert!(
            matches!(
                &err,
                SigningGateError::SlashingBlocked(SlashingError::SlashableAttestation(
                    AttestationSlashingViolation::SourceExceedsTarget {
                        source_epoch: 20,
                        target_epoch: 9
                    }
                ))
            ),
            "expected SlashingBlocked(SourceExceedsTarget {{ 20, 9 }}), got {err:?}"
        );
        assert_eq!(hooks.blocked.load(Ordering::SeqCst), 1);
        assert_eq!(hooks.success.load(Ordering::SeqCst), 0);
        assert_eq!(sign_calls.load(Ordering::SeqCst), 0, "BLS must not be reached");
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        assert!(db.get_attestations(&pubkey_hex).expect("rows").is_empty());

        match crate::classify(&err) {
            crate::GateErrClass::SlashingBlocked {
                client_message, is_slashable_violation, ..
            } => {
                assert!(is_slashable_violation, "a rule refusal, not a DB error");
                assert!(
                    client_message.contains("source epoch 20 is above target epoch 9"),
                    "{client_message}"
                );
            }
            other => panic!("expected the SlashingBlocked class, got {other:?}"),
        }
    }

    /// Hang guard for joins on the parked-sign tests. Not an ordering wait.
    const JOIN_GUARD: Duration = Duration::from_secs(30);

    /// Live `Arc`s on `pubkey`'s lock: the map entry, each guard, each parked
    /// `lock_owned` future and this probe.
    fn lock_handles(locks: &ValidatorLockMap, pubkey: &[u8; 48]) -> usize {
        Arc::strong_count(&locks.get(pubkey))
    }

    struct ParkedSign {
        locks: Arc<ValidatorLockMap>,
        pubkey: PublicKey,
        enablement: Arc<dyn SigningEnablement>,
        signer: Arc<dyn Signer>,
        db: Arc<SlashingDb>,
        kind: SlashableKind,
        /// `None` installs no scope (the `test-utils` missing-scope rule).
        admission: Option<crate::BeaconAdmission>,
        hooks: Arc<dyn SignHooks>,
        policy: TimeoutPolicySource,
        barrier: Option<Arc<dyn PreReserveBarrier>>,
    }

    /// Counts the entries into the pre-reserve barrier.
    #[derive(Default)]
    struct CountingBarrier(AtomicU64);
    #[async_trait]
    impl PreReserveBarrier for CountingBarrier {
        async fn wait(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Spawn [`sign_slashable`] while the caller holds the per-pubkey lock and
    /// return once the sign is parked on that lock.
    ///
    /// Needs a current-thread runtime. The spawned task fires `parked`, then
    /// runs without yielding until the held lock parks it, so the caller
    /// resumes only after that. The `lock_handles` assertion checks it.
    async fn spawn_parked_on_lock(
        p: ParkedSign,
    ) -> tokio::task::JoinHandle<Result<Vec<u8>, SigningGateError>> {
        let ParkedSign {
            locks,
            pubkey,
            enablement,
            signer,
            db,
            kind,
            admission,
            hooks,
            policy,
            barrier,
        } = p;
        let pubkey_bytes = pubkey.to_bytes();
        let probe = Arc::clone(&locks);
        let before = lock_handles(&probe, &pubkey_bytes);
        let parked = Arc::new(tokio::sync::Notify::new());
        let fired = Arc::clone(&parked);
        let join = tokio::spawn(async move {
            let sign = async move {
                fired.notify_one();
                sign_slashable(SignSlashableRequest {
                    locks: locks.as_ref(),
                    pubkey: &pubkey,
                    enablement,
                    signer,
                    signing_root: [0x44; 32],
                    sign_timeout: Duration::from_secs(4),
                    policy,
                    hooks,
                    metrics: Arc::new(SignerMetrics::for_test()),
                    op_name: "test_parked_sign",
                    slashing_db: db,
                    client_cn: "test".into(),
                    gvr: GVR,
                    kind,
                    fork_name: None,
                    #[cfg(any(test, feature = "test-utils"))]
                    pre_reserve_barrier: barrier,
                })
                .await
            };
            match admission {
                Some(admission) => crate::with_beacon_admission(admission, sign).await,
                None => sign.await,
            }
        });
        parked.notified().await;
        assert_eq!(
            lock_handles(&probe, &pubkey_bytes),
            before + 1,
            "the sign must be parked on the held per-pubkey lock"
        );
        join
    }

    /// Enablement re-check under the lock: a flip to disabled during the lock
    /// wait must refuse.
    #[tokio::test(flavor = "current_thread")]
    async fn test_core_enablement_recheck_under_lock() {
        let sk = SecretKey::generate();
        let (pubkey, signer) = make_local(sk);
        let pubkey_bytes = pubkey.to_bytes();
        let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
        let locks = Arc::new(ValidatorLockMap::new());
        let enablement = Arc::new(FlipEnablement { enabled: AtomicBool::new(true) });

        // Hold the per-pubkey lock so sign_slashable blocks before recheck.
        let held = locks.lock(&pubkey_bytes).await;
        let join = spawn_parked_on_lock(ParkedSign {
            locks: Arc::clone(&locks),
            pubkey: pubkey.clone(),
            enablement: Arc::clone(&enablement) as Arc<dyn SigningEnablement>,
            signer,
            db: Arc::clone(&db),
            kind: SlashableKind::Block { slot: 13 },
            admission: None,
            hooks: Arc::new(NoopSignHooks),
            policy: TimeoutPolicySource::Fixed(TimeoutPolicy::DiscardStagedRow),
            barrier: None,
        })
        .await;

        enablement.enabled.store(false, Ordering::SeqCst);
        drop(held);

        let result =
            tokio::time::timeout(JOIN_GUARD, join).await.expect("hang guard").expect("join");
        assert!(
            matches!(result, Err(SigningGateError::BlockedByDoppelganger)),
            "recheck under lock must refuse after flip; got {result:?}"
        );
    }

    /// W4-S4a (766-1, 766-2): a generation that moves while the sign waits for
    /// the per-validator lock refuses under the lock, before the test barrier,
    /// the policy resolve and any reserve. The refusal logs one WARN with a
    /// truncated pubkey and calls no hook.
    #[tokio::test(flavor = "current_thread")]
    async fn test_core_admission_recheck_under_lock() {
        let attestation = SlashableKind::Attestation { source_epoch: 3, target_epoch: 4 };
        // (case, kind, generation count, index bumped during the lock wait)
        let cases: [(&str, SlashableKind, usize, Option<usize>); 5] = [
            ("one generation, bumped", attestation, 1, Some(0)),
            ("three generations, middle bumped", attestation, 3, Some(1)),
            ("block, one generation, bumped", SlashableKind::Block { slot: 41 }, 1, Some(0)),
            ("one generation, unchanged (control)", attestation, 1, None),
            (
                "block, one generation, unchanged (control)",
                SlashableKind::Block { slot: 42 },
                1,
                None,
            ),
        ];
        for (case, kind, count, bumped) in cases {
            let (pubkey, inner) = make_local(SecretKey::generate());
            let pubkey_bytes = pubkey.to_bytes();
            let pubkey_hex = hex::encode(pubkey_bytes);
            let calls = Arc::new(AtomicU64::new(0));
            let signer: Arc<dyn Signer> =
                Arc::new(CountingSigner { inner, calls: Arc::clone(&calls) });
            let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
            let locks = Arc::new(ValidatorLockMap::new());
            let generations: Vec<Arc<AtomicU64>> =
                (0..count).map(|i| Arc::new(AtomicU64::new(10 * i as u64))).collect();
            let admission = generations.iter().skip(1).fold(
                crate::BeaconAdmission::new(0, Arc::clone(&generations[0])),
                |admission, g| admission.and_generation(g.load(Ordering::Acquire), Arc::clone(g)),
            );
            let hooks = Arc::new(CountingHooks::new());
            let barrier = Arc::new(CountingBarrier::default());
            let resolves = Arc::new(AtomicU64::new(0));
            let resolves_c = Arc::clone(&resolves);
            let resolve = move || {
                resolves_c.fetch_add(1, Ordering::SeqCst);
                TimeoutPolicy::DiscardStagedRow
            };
            let logs = LogBuf::default();
            let writer = logs.clone();
            let _log_guard = tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_writer(move || writer.clone())
                    .with_ansi(false)
                    .with_max_level(tracing::Level::WARN)
                    .finish(),
            );

            let held = locks.lock(&pubkey_bytes).await;
            let join = spawn_parked_on_lock(ParkedSign {
                locks: Arc::clone(&locks),
                pubkey: pubkey.clone(),
                enablement: Arc::new(AlwaysEnabled),
                signer,
                db: Arc::clone(&db),
                kind,
                admission: Some(admission),
                hooks: Arc::clone(&hooks) as Arc<dyn SignHooks>,
                policy: TimeoutPolicySource::ResolveUnderLock(Arc::new(resolve)),
                barrier: Some(Arc::clone(&barrier) as Arc<dyn PreReserveBarrier>),
            })
            .await;
            if let Some(i) = bumped {
                generations[i].fetch_add(1, Ordering::Release);
            }
            drop(held);

            let result =
                tokio::time::timeout(JOIN_GUARD, join).await.expect("hang guard").expect("join");
            let rows = slashing_rows(&db, &pubkey_hex, kind);
            let text = String::from_utf8(logs.0.lock().clone()).expect("utf8 log");
            let refusals: Vec<&str> = text
                .lines()
                .filter(|l| {
                    l.contains("sign_slashable: beacon node admission revoked (under lock)")
                })
                .collect();
            assert!(
                locks.get(&pubkey_bytes).try_lock().is_ok(),
                "{case}: the per-validator lock must be free once the sign returns"
            );
            if bumped.is_some() {
                assert_eq!(calls.load(Ordering::SeqCst), 0, "{case}: BLS must not be reached");
                assert_eq!(rows, 0, "{case}: no slashing row may be written");
                assert!(
                    matches!(result, Err(SigningGateError::BeaconAdmissionRevoked)),
                    "{case}: expected BeaconAdmissionRevoked, got {result:?}"
                );
                assert_eq!(
                    hooks.counts(),
                    [0, 0, 0, 0],
                    "{case}: refused before reserve: hooks [safe, blocked, tx_hold, success]"
                );
                assert_eq!(
                    barrier.0.load(Ordering::SeqCst),
                    0,
                    "{case}: the refusal must come before the pre-reserve barrier"
                );
                assert_eq!(
                    resolves.load(Ordering::SeqCst),
                    0,
                    "{case}: the refusal must come before the policy resolve"
                );
                assert_eq!(refusals.len(), 1, "{case}: one refusal line: {text}");
                let truncated = TruncatedPubkey::new(&pubkey_hex).to_string();
                assert!(
                    refusals[0].contains("WARN")
                        && refusals[0].contains(&truncated)
                        && refusals[0].contains("op=\"test_parked_sign\""),
                    "{case}: expected a WARN with pubkey {truncated} and the op: {}",
                    refusals[0]
                );
                assert!(
                    !text.contains(&pubkey_hex),
                    "{case}: the full pubkey must not be logged: {text}"
                );
            } else {
                result.unwrap_or_else(|e| panic!("{case}: an unchanged admission signs: {e:?}"));
                assert_eq!(calls.load(Ordering::SeqCst), 1, "{case}: one BLS call");
                assert_eq!(rows, 1, "{case}: one slashing row");
                assert_eq!(barrier.0.load(Ordering::SeqCst), 1, "{case}: barrier entered once");
                assert_eq!(resolves.load(Ordering::SeqCst), 2, "{case}: policy resolved twice");
                assert!(refusals.is_empty(), "{case}: no refusal line: {text}");
            }
        }
    }

    /// Detected and revoked during the same lock wait: doppelganger is checked
    /// first, so the refusal stays `BlockedByDoppelganger` (#736 contract),
    /// for a block and for an attestation.
    #[tokio::test(flavor = "current_thread")]
    async fn test_core_doppelganger_wins_under_lock_when_admission_also_moved() {
        for kind in [
            SlashableKind::Block { slot: 21 },
            SlashableKind::Attestation { source_epoch: 21, target_epoch: 22 },
        ] {
            let (pubkey, inner) = make_local(SecretKey::generate());
            let pubkey_bytes = pubkey.to_bytes();
            let calls = Arc::new(AtomicU64::new(0));
            let signer: Arc<dyn Signer> =
                Arc::new(CountingSigner { inner, calls: Arc::clone(&calls) });
            let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
            let locks = Arc::new(ValidatorLockMap::new());
            let enablement = Arc::new(FlipEnablement { enabled: AtomicBool::new(true) });
            let generation = Arc::new(AtomicU64::new(0));

            let held = locks.lock(&pubkey_bytes).await;
            let join = spawn_parked_on_lock(ParkedSign {
                locks: Arc::clone(&locks),
                pubkey: pubkey.clone(),
                enablement: Arc::clone(&enablement) as Arc<dyn SigningEnablement>,
                signer,
                db: Arc::clone(&db),
                kind,
                admission: Some(crate::BeaconAdmission::new(0, Arc::clone(&generation))),
                hooks: Arc::new(NoopSignHooks),
                policy: TimeoutPolicySource::Fixed(TimeoutPolicy::DiscardStagedRow),
                barrier: None,
            })
            .await;
            enablement.enabled.store(false, Ordering::SeqCst);
            generation.fetch_add(1, Ordering::Release);
            drop(held);

            let result =
                tokio::time::timeout(JOIN_GUARD, join).await.expect("hang guard").expect("join");
            assert_eq!(calls.load(Ordering::SeqCst), 0, "{kind:?}: BLS must not be reached");
            let rows = slashing_rows(&db, &hex::encode(pubkey_bytes), kind);
            assert_eq!(rows, 0, "{kind:?}: no slashing row may be written");
            assert!(
                matches!(result, Err(SigningGateError::BlockedByDoppelganger)),
                "{kind:?}: doppelganger must win over a moved admission; got {result:?}"
            );
        }
    }

    /// W4-S4a (D5): a direct core caller with no admission scope fails closed
    /// under the lock, as in a production build. The core has no entry check.
    #[tokio::test(flavor = "current_thread")]
    async fn test_core_missing_scope_refused_under_lock() {
        for kind in [
            SlashableKind::Block { slot: 31 },
            SlashableKind::Attestation { source_epoch: 5, target_epoch: 6 },
        ] {
            let (pubkey, inner) = make_local(SecretKey::generate());
            let pubkey_bytes = pubkey.to_bytes();
            let pubkey_hex = hex::encode(pubkey_bytes);
            let calls = Arc::new(AtomicU64::new(0));
            let signer: Arc<dyn Signer> =
                Arc::new(CountingSigner { inner, calls: Arc::clone(&calls) });
            let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
            let locks = ValidatorLockMap::new();
            let hooks = Arc::new(CountingHooks::new());

            let result =
                crate::require_beacon_admission_scope(sign_slashable(SignSlashableRequest {
                    locks: &locks,
                    pubkey: &pubkey,
                    enablement: Arc::new(AlwaysEnabled),
                    signer,
                    signing_root: [0x66; 32],
                    sign_timeout: Duration::from_secs(4),
                    policy: TimeoutPolicySource::Fixed(TimeoutPolicy::DiscardStagedRow),
                    hooks: Arc::clone(&hooks) as Arc<dyn SignHooks>,
                    metrics: Arc::new(SignerMetrics::for_test()),
                    op_name: "test_missing_scope",
                    slashing_db: Arc::clone(&db),
                    client_cn: "test".into(),
                    gvr: GVR,
                    kind,
                    fork_name: None,
                    #[cfg(any(test, feature = "test-utils"))]
                    pre_reserve_barrier: None,
                }))
                .await;

            assert!(
                matches!(result, Err(SigningGateError::BeaconAdmissionRevoked)),
                "{kind:?}: a missing scope must be refused; got {result:?}"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0, "{kind:?}: BLS must not be reached");
            let blocks = db.get_blocks(&pubkey_hex).expect("block rows");
            let attestations = db.get_attestations(&pubkey_hex).expect("attestation rows");
            assert!(
                blocks.is_empty() && attestations.is_empty(),
                "{kind:?}: no slashing row may be written: {blocks:?} {attestations:?}"
            );
            assert_eq!(
                hooks.counts(),
                [0, 0, 0, 0],
                "{kind:?}: refused before reserve: hooks [safe, blocked, tx_hold, success]"
            );
            assert!(
                locks.get(&pubkey_bytes).try_lock().is_ok(),
                "{kind:?}: the per-validator lock must be free once the sign returns"
            );
        }
    }

    // ── W4-S4b: admission re-check after the reservation ──────────────────────

    /// Doppelganger double: detection closes `is_signing_enabled` and opens
    /// `blocked_by_doppelganger` at once.
    struct DetectableEnablement {
        detected: AtomicBool,
    }
    impl SigningEnablement for DetectableEnablement {
        fn is_signing_enabled(&self, _pubkey: &PublicKey) -> bool {
            !self.detected.load(Ordering::SeqCst)
        }

        fn voluntary_exit_only(&self) -> bool {
            false
        }

        fn blocked_by_doppelganger(&self, _pubkey: &PublicKey) -> bool {
            self.detected.load(Ordering::SeqCst)
        }
    }

    fn reconcile_count(db: &SlashingDb, kind: &str, outcome: &str) -> u64 {
        db.metrics().reconcile.with_label_values(&[kind, outcome]).get()
    }

    fn slashing_rows(db: &SlashingDb, pubkey_hex: &str, kind: SlashableKind) -> usize {
        match kind {
            SlashableKind::Block { .. } => db.get_blocks(pubkey_hex).expect("block rows").len(),
            SlashableKind::Attestation { .. } => {
                db.get_attestations(pubkey_hex).expect("attestation rows").len()
            }
        }
    }

    struct AfterReserveRun {
        result: Result<Vec<u8>, SigningGateError>,
        bls_calls: u64,
        /// Slashing rows for the pubkey once the sign returned.
        rows: usize,
        hooks: Arc<CountingHooks>,
    }

    /// `sign_slashable` under `admission`, with a `ResolveUnderLock` closure
    /// that runs `after_reserve` on its second call. That call is the SEC-1
    /// re-resolve inside `reserve_then_sign`: after the reservation, before the
    /// doppelganger and admission checks and BLS. Asserts for every caller
    /// that the per-validator lock is held when the hook runs and free once
    /// the sign returns.
    ///
    /// Deliberately not inside `require_beacon_admission_scope`: a capture
    /// that lost the scope to the blocking thread reads as open and signs.
    async fn sign_with_after_reserve_hook(
        kind: SlashableKind,
        policy: TimeoutPolicy,
        admission: crate::BeaconAdmission,
        enablement: Arc<dyn SigningEnablement>,
        db: Arc<SlashingDb>,
        after_reserve: impl Fn() + Send + Sync + 'static,
    ) -> AfterReserveRun {
        let (pubkey, inner) = make_local(SecretKey::generate());
        let pubkey_bytes = pubkey.to_bytes();
        let pubkey_hex = hex::encode(pubkey_bytes);
        let calls = Arc::new(AtomicU64::new(0));
        let signer: Arc<dyn Signer> = Arc::new(CountingSigner { inner, calls: Arc::clone(&calls) });
        let hooks = Arc::new(CountingHooks::new());
        let locks = Arc::new(ValidatorLockMap::new());
        let resolves = Arc::new(AtomicU64::new(0));
        let rows_at_hook = Arc::new(AtomicU64::new(u64::MAX));
        let lock_held_at_hook = Arc::new(AtomicBool::new(false));
        let (resolves_c, rows_c, db_c, pk_c) =
            (Arc::clone(&resolves), Arc::clone(&rows_at_hook), Arc::clone(&db), pubkey_hex.clone());
        let (locks_c, held_c) = (Arc::clone(&locks), Arc::clone(&lock_held_at_hook));
        let resolve = move || {
            if resolves_c.fetch_add(1, Ordering::SeqCst) == 1 {
                rows_c.store(slashing_rows(&db_c, &pk_c, kind) as u64, Ordering::SeqCst);
                held_c.store(locks_c.get(&pubkey_bytes).try_lock().is_err(), Ordering::SeqCst);
                after_reserve();
            }
            policy
        };

        let result = crate::with_beacon_admission(
            admission,
            sign_slashable(SignSlashableRequest {
                locks: &locks,
                pubkey: &pubkey,
                enablement,
                signer,
                signing_root: [0x77; 32],
                sign_timeout: Duration::from_secs(4),
                policy: TimeoutPolicySource::ResolveUnderLock(Arc::new(resolve)),
                hooks: Arc::clone(&hooks) as Arc<dyn SignHooks>,
                metrics: Arc::new(SignerMetrics::for_test()),
                op_name: "test_after_reserve",
                slashing_db: Arc::clone(&db),
                client_cn: "test".into(),
                gvr: GVR,
                kind,
                fork_name: None,
                #[cfg(any(test, feature = "test-utils"))]
                pre_reserve_barrier: None,
            }),
        )
        .await;

        assert_eq!(resolves.load(Ordering::SeqCst), 2, "{kind:?}: policy resolved twice");
        assert_eq!(
            rows_at_hook.load(Ordering::SeqCst),
            1,
            "{kind:?}: the hook must run after the reservation committed"
        );
        assert!(
            lock_held_at_hook.load(Ordering::SeqCst),
            "{kind:?}: the per-validator lock must be held when the after-reserve hook runs"
        );
        assert!(
            locks.get(&pubkey_bytes).try_lock().is_ok(),
            "{kind:?}: the per-validator lock must be free once the sign returns"
        );
        AfterReserveRun {
            result,
            bls_calls: calls.load(Ordering::SeqCst),
            rows: slashing_rows(&db, &pubkey_hex, kind),
            hooks,
        }
    }

    /// Wall-clock floor that the after-reserve hook adds to the tx hold window.
    /// A lower bound only: the test does not wait on it.
    const HOOK_HOLD: Duration = Duration::from_millis(25);

    /// W4-S4b (766-1): a generation that moves after the reservation refuses
    /// before BLS and deletes the reserved row under either timeout policy:
    /// no backend has seen the root. The per-validator lock is held at that
    /// point, and the one tx hold value of the refusal covers the reservation
    /// and the hook (ARCH-5b: reserve start to the refusal).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_core_admission_recheck_after_reserve_before_bls() {
        let cases = [
            ("discard, bumped", TimeoutPolicy::DiscardStagedRow, true),
            ("retain, bumped", TimeoutPolicy::RetainStagedRow, true),
            ("discard, unchanged (control)", TimeoutPolicy::DiscardStagedRow, false),
        ];
        for (case, policy, bump) in cases {
            let generation = Arc::new(AtomicU64::new(0));
            let moved = Arc::clone(&generation);
            let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
            let run = sign_with_after_reserve_hook(
                SlashableKind::Block { slot: 51 },
                policy,
                crate::BeaconAdmission::new(0, generation),
                Arc::new(AlwaysEnabled),
                Arc::clone(&db),
                move || {
                    if bump {
                        std::thread::sleep(HOOK_HOLD);
                        moved.fetch_add(1, Ordering::Release);
                    }
                },
            )
            .await;
            let hooks = run.hooks.counts();

            if !bump {
                run.result
                    .unwrap_or_else(|e| panic!("{case}: an unchanged admission signs: {e:?}"));
                assert_eq!(run.bls_calls, 1, "{case}: one BLS call");
                assert_eq!(run.rows, 1, "{case}: the block row stays");
                continue;
            }
            assert_eq!(run.bls_calls, 0, "{case}: BLS must not be reached");
            assert_eq!(run.rows, 0, "{case}: the reserved block row must be deleted");
            assert_eq!(
                reconcile_count(&db, tx_hold_kind::BLOCK, reconcile_outcome::DELETED),
                1,
                "{case}: rvc_slashing_reconcile_total{{kind=block,outcome=deleted}}"
            );
            assert!(
                matches!(run.result, Err(SigningGateError::BeaconAdmissionRevoked)),
                "{case}: expected BeaconAdmissionRevoked, got {:?}",
                run.result
            );
            assert_eq!(hooks, [1, 0, 1, 0], "{case}: hooks [safe, blocked, tx_hold, success]");
            let held_ms = run.hooks.tx_hold_ms.lock().clone();
            assert!(
                held_ms.len() == 1 && held_ms[0] >= HOOK_HOLD.as_secs_f64() * 1000.0,
                "{case}: the refusal's tx hold must span the hook ({HOOK_HOLD:?}): {held_ms:?}"
            );
        }
    }

    /// W4-S4b: the compensating delete fails, so the reserved row stays
    /// (fail closed) and the sign is still refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn admission_refusal_keeps_the_row_when_reconcile_fails() {
        let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
        let generation = Arc::new(AtomicU64::new(0));
        let (moved, faulty) = (Arc::clone(&generation), Arc::clone(&db));
        let run = sign_with_after_reserve_hook(
            SlashableKind::Block { slot: 53 },
            TimeoutPolicy::DiscardStagedRow,
            crate::BeaconAdmission::new(0, generation),
            Arc::new(AlwaysEnabled),
            Arc::clone(&db),
            move || {
                moved.fetch_add(1, Ordering::Release);
                faulty.fail_next_commits(1);
            },
        )
        .await;

        assert_eq!(run.bls_calls, 0, "BLS must not be reached");
        assert_eq!(run.rows, 1, "a failed delete keeps the reserved row");
        assert_eq!(
            reconcile_count(&db, tx_hold_kind::BLOCK, reconcile_outcome::FAILED),
            1,
            "rvc_slashing_reconcile_total{{kind=block,outcome=failed}}"
        );
        assert!(
            matches!(run.result, Err(SigningGateError::BeaconAdmissionRevoked)),
            "a failed delete still refuses; got {:?}",
            run.result
        );
    }

    /// W4-S4b: the second of two attached generations moves after the
    /// reservation of an attestation, under either timeout policy.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_core_admission_recheck_after_reserve_for_an_attestation() {
        for policy in [TimeoutPolicy::DiscardStagedRow, TimeoutPolicy::RetainStagedRow] {
            let primary = Arc::new(AtomicU64::new(0));
            let proposer = Arc::new(AtomicU64::new(7));
            let moved = Arc::clone(&proposer);
            let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
            let run = sign_with_after_reserve_hook(
                SlashableKind::Attestation { source_epoch: 8, target_epoch: 9 },
                policy,
                crate::BeaconAdmission::new(0, primary).and_generation(7, proposer),
                Arc::new(AlwaysEnabled),
                Arc::clone(&db),
                move || {
                    moved.fetch_add(1, Ordering::Release);
                },
            )
            .await;

            assert_eq!(run.bls_calls, 0, "{policy:?}: BLS must not be reached");
            assert_eq!(run.rows, 0, "{policy:?}: the reserved attestation row must be deleted");
            assert_eq!(
                reconcile_count(&db, tx_hold_kind::ATTESTATION, reconcile_outcome::DELETED),
                1,
                "{policy:?}: rvc_slashing_reconcile_total{{kind=attestation,outcome=deleted}}"
            );
            assert!(
                matches!(run.result, Err(SigningGateError::BeaconAdmissionRevoked)),
                "{policy:?}: expected BeaconAdmissionRevoked, got {:?}",
                run.result
            );
        }
    }

    /// W4-S4b: detected and revoked after the reservation. Doppelganger is
    /// checked first, so the refusal is `BlockedByDoppelganger` and the row
    /// stays (a doppelganger may sign the same duty), for a block and for an
    /// attestation.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn doppelganger_wins_after_reserve_and_keeps_the_row() {
        for kind in [
            SlashableKind::Block { slot: 55 },
            SlashableKind::Attestation { source_epoch: 55, target_epoch: 56 },
        ] {
            let enablement = Arc::new(DetectableEnablement { detected: AtomicBool::new(false) });
            let generation = Arc::new(AtomicU64::new(0));
            let (detect, moved) = (Arc::clone(&enablement), Arc::clone(&generation));
            let run = sign_with_after_reserve_hook(
                kind,
                TimeoutPolicy::DiscardStagedRow,
                crate::BeaconAdmission::new(0, generation),
                enablement,
                Arc::new(SlashingDb::open_in_memory().expect("db")),
                move || {
                    detect.detected.store(true, Ordering::SeqCst);
                    moved.fetch_add(1, Ordering::Release);
                },
            )
            .await;

            assert_eq!(run.bls_calls, 0, "{kind:?}: BLS must not be reached");
            assert_eq!(run.rows, 1, "{kind:?}: a doppelganger refusal keeps the reserved row");
            assert!(
                matches!(run.result, Err(SigningGateError::BlockedByDoppelganger)),
                "{kind:?}: doppelganger must win over a moved admission after reserve; got {:?}",
                run.result
            );
        }
    }

    /// Detection lands after the first `blocked_by_doppelganger` read: that
    /// read returns `false` and sets the detection.
    struct DetectsAfterFirstRead {
        detected: AtomicBool,
        reads: AtomicU64,
    }
    impl SigningEnablement for DetectsAfterFirstRead {
        fn is_signing_enabled(&self, _pubkey: &PublicKey) -> bool {
            !self.detected.load(Ordering::SeqCst)
        }

        fn voluntary_exit_only(&self) -> bool {
            false
        }

        fn blocked_by_doppelganger(&self, _pubkey: &PublicKey) -> bool {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.detected.swap(true, Ordering::SeqCst)
        }
    }

    /// #943 (RSA N4): detection lands after the doppelganger check that
    /// follows the reservation, and before the admission check refuses. The
    /// doppelganger refusal still wins: `BlockedByDoppelganger`, row kept.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn doppelganger_detected_after_its_check_still_wins_over_the_admission_refusal() {
        for kind in [
            SlashableKind::Block { slot: 58 },
            SlashableKind::Attestation { source_epoch: 58, target_epoch: 59 },
        ] {
            let enablement = Arc::new(DetectsAfterFirstRead {
                detected: AtomicBool::new(false),
                reads: AtomicU64::new(0),
            });
            let generation = Arc::new(AtomicU64::new(0));
            let moved = Arc::clone(&generation);
            let run = sign_with_after_reserve_hook(
                kind,
                TimeoutPolicy::DiscardStagedRow,
                crate::BeaconAdmission::new(0, generation),
                Arc::clone(&enablement) as Arc<dyn SigningEnablement>,
                Arc::new(SlashingDb::open_in_memory().expect("db")),
                move || {
                    moved.fetch_add(1, Ordering::Release);
                },
            )
            .await;

            assert_eq!(run.bls_calls, 0, "{kind:?}: BLS must not be reached");
            assert!(
                matches!(run.result, Err(SigningGateError::BlockedByDoppelganger)),
                "{kind:?}: detection seen at the admission refusal must win; got {:?}",
                run.result
            );
            assert_eq!(run.rows, 1, "{kind:?}: a doppelganger refusal keeps the reserved row");
            assert_eq!(
                enablement.reads.load(Ordering::SeqCst),
                2,
                "{kind:?}: the after-reserve check and the admission refusal each read detection"
            );
        }
    }

    /// `fmt` output buffer for a thread-local subscriber.
    #[derive(Clone, Default)]
    struct LogBuf(Arc<parking_lot::Mutex<Vec<u8>>>);
    impl std::io::Write for LogBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    const PANIC_SENTINEL: &str = "sentinel-1168-payload";

    struct PanicSigner;
    #[async_trait]
    impl Signer for PanicSigner {
        async fn sign(
            &self,
            _signing_root: &Root,
            _pubkey: &[u8; 48],
        ) -> Result<Signature, SigningError> {
            panic!("{PANIC_SENTINEL}")
        }
        fn public_keys(&self) -> Vec<[u8; 48]> {
            vec![]
        }
    }

    fn capture_logs() -> (LogBuf, tracing::subscriber::DefaultGuard) {
        let logs = LogBuf::default();
        let writer = logs.clone();
        let guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .with_max_level(tracing::Level::TRACE)
                .finish(),
        );
        (logs, guard)
    }

    fn log_text(logs: &LogBuf) -> String {
        String::from_utf8(logs.0.lock().clone()).expect("utf8 log")
    }

    /// #1168: a signer that panics inside the blocking body gives an error and
    /// an ERROR line with the kind, and no part of the panic payload.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_blocking_task_panic_returns_and_logs_no_payload() {
        let pubkey = SecretKey::generate().public_key();
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
        let locks = ValidatorLockMap::new();
        let (logs, _guard) = capture_logs();

        let result = sign_slashable(SignSlashableRequest {
            locks: &locks,
            pubkey: &pubkey,
            enablement: Arc::new(AlwaysEnabled),
            signer: Arc::new(PanicSigner),
            signing_root: [0x68; 32],
            sign_timeout: Duration::from_secs(4),
            policy: TimeoutPolicySource::Fixed(TimeoutPolicy::DiscardStagedRow),
            hooks: Arc::new(NoopSignHooks),
            metrics: Arc::new(SignerMetrics::for_test()),
            op_name: "test_panic",
            slashing_db: Arc::clone(&db),
            client_cn: "test".into(),
            gvr: GVR,
            kind: SlashableKind::Block { slot: 68 },
            fork_name: None,
            #[cfg(any(test, feature = "test-utils"))]
            pre_reserve_barrier: None,
        })
        .await;

        let err = result.expect_err("a panicked sign fails");
        let SigningGateError::SigningFailed(ref message) = err else {
            panic!("expected SigningFailed, got {err:?}");
        };
        for output in [message.clone(), err.to_string(), format!("{err:?}")] {
            assert!(!output.contains("sentinel"), "the error has the panic payload: {output}");
        }
        let text = log_text(&logs);
        assert!(!text.contains("sentinel"), "the log has the panic payload: {text}");
        assert!(!text.contains(&pubkey_hex), "the log has the full pubkey: {text}");
        assert!(
            message.starts_with("test_panic task ") && message.ends_with(" panicked"),
            "{message}"
        );
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("sign_slashable: blocking task did not finish"))
            .collect();
        assert_eq!(lines.len(), 1, "one ERROR line: {text}");
        assert!(
            lines[0].contains("ERROR")
                && lines[0].contains("kind=\"panicked\"")
                && lines[0].contains("task_id=")
                && lines[0].contains("op=\"test_panic\""),
            "{}",
            lines[0]
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_panicked_join_error_maps_to_its_kind_and_task_id() {
        let err = tokio::task::spawn_blocking(|| panic!("{PANIC_SENTINEL}"))
            .await
            .expect_err("the task panics");
        let (logs, _guard) = capture_logs();
        let pubkey_hex = "aa".repeat(48);

        let mapped = blocking_task_failure("op_a", &pubkey_hex, &err);

        let expected = format!("op_a task {} panicked", err.id());
        assert!(
            matches!(mapped, SigningGateError::SigningFailed(ref m) if *m == expected),
            "{mapped:?}"
        );
        let text = log_text(&logs);
        assert!(!text.contains("sentinel"), "{text}");
        assert!(!text.contains(&pubkey_hex), "{text}");
        assert!(text.contains(&format!("task_id={}", err.id())), "{text}");
        assert!(text.contains("kind=\"panicked\""), "{text}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_cancelled_join_error_is_not_reported_as_a_panic() {
        let handle = tokio::spawn(std::future::pending::<()>());
        handle.abort();
        let err = handle.await.expect_err("the task is cancelled");
        let (logs, _guard) = capture_logs();
        let pubkey_hex = "bb".repeat(48);

        let mapped = blocking_task_failure("op_b", &pubkey_hex, &err);

        let expected = format!("op_b task {} cancelled", err.id());
        assert!(
            matches!(mapped, SigningGateError::SigningFailed(ref m) if *m == expected),
            "{mapped:?}"
        );
        let text = log_text(&logs);
        assert!(text.contains("kind=\"cancelled\""), "{text}");
        assert!(!text.contains(&pubkey_hex), "{text}");
    }

    /// W4-S4b: the after-reserve refusal logs one WARN with the outcome of
    /// the compensating delete and a truncated pubkey. #943: an identical
    /// re-sign deletes nothing, so the WARN says `not_applicable`, not that a
    /// row was removed. The refusal returns before `block_on`, so the session
    /// runs on this thread and a thread-local subscriber sees it.
    #[test]
    fn test_reserve_then_sign_admission_refusal_warns_once() {
        let runtime = tokio::runtime::Builder::new_current_thread().build().expect("runtime");
        let _context = runtime.enter();
        let cases = [
            ("row deleted", false, false, reconcile_outcome::DELETED, 0),
            ("delete fails", true, false, reconcile_outcome::FAILED, 1),
            ("identical re-sign", false, true, reconcile_outcome::NOT_APPLICABLE, 1),
        ];
        for (case, delete_fails, resign, outcome, rows_after) in cases {
            let (pubkey, signer) = make_local(SecretKey::generate());
            let pubkey_hex = hex::encode(pubkey.to_bytes());
            let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
            if resign {
                db.reserve_block(&pubkey_hex, 57, Some(hex::encode([0x78; 32])), &GVR)
                    .expect("earlier sign");
            }
            let mut session = session_for_reserve(
                signer,
                &pubkey,
                [0x78; 32],
                Duration::from_secs(4),
                TimeoutPolicy::DiscardStagedRow,
                None,
                Arc::clone(&db),
                Arc::new(NoopSignHooks),
            );
            session.admission = crate::CapturedAdmission::Missing { revokes: true };
            let logs = LogBuf::default();
            let writer = logs.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .with_max_level(tracing::Level::WARN)
                .finish();
            let (db_r, pk) = (Arc::clone(&db), pubkey_hex.clone());
            let result = tracing::subscriber::with_default(subscriber, || {
                session.reserve_then_sign(move || {
                    let reservation =
                        db_r.reserve_block(&pk, 57, Some(hex::encode([0x78; 32])), &GVR);
                    if delete_fails {
                        db_r.fail_next_commits(1);
                    }
                    reservation
                })
            });

            assert!(
                matches!(result, Err(SigningGateError::BeaconAdmissionRevoked)),
                "{case}: expected BeaconAdmissionRevoked, got {result:?}"
            );
            let rows = db.get_blocks(&pubkey_hex).expect("rows").len();
            assert_eq!(rows, rows_after, "{case}: block rows after the refusal");
            let text = String::from_utf8(logs.0.lock().clone()).expect("utf8 log");
            let warns: Vec<&str> = text
                .lines()
                .filter(|l| l.contains("beacon node admission revoked after reserve, before BLS"))
                .collect();
            assert_eq!(warns.len(), 1, "{case}: one refusal line: {text}");
            let field = format!("reconcile=\"{outcome}\"");
            assert!(
                warns[0].contains("WARN") && warns[0].contains(&field),
                "{case}: expected {field}: {}",
                warns[0]
            );
            assert_eq!(
                text.lines()
                    .filter(|l| {
                        l.contains("ERROR")
                            && l.contains("reserve_then_sign: compensating delete failed")
                    })
                    .count(),
                usize::from(delete_fails),
                "{case}: retained-row ERROR lines: {text}"
            );
            assert!(
                !text.contains(&pubkey_hex),
                "{case}: the full pubkey must not be logged: {text}"
            );
        }
    }

    /// W4-S4b: a refused identical re-sign (`inserted: false`) keeps the
    /// earlier row, which backs a completed sign. Only the row this call
    /// inserted may be deleted.
    #[test]
    fn admission_refusal_keeps_a_preexisting_identical_row() {
        let runtime = tokio::runtime::Builder::new_current_thread().build().expect("runtime");
        let _context = runtime.enter();
        let root = [0x79; 32];
        for kind in [
            SlashableKind::Block { slot: 61 },
            SlashableKind::Attestation { source_epoch: 3, target_epoch: 4 },
        ] {
            let (pubkey, inner) = make_local(SecretKey::generate());
            let pubkey_hex = hex::encode(pubkey.to_bytes());
            let calls = Arc::new(AtomicU64::new(0));
            let signer: Arc<dyn Signer> =
                Arc::new(CountingSigner { inner, calls: Arc::clone(&calls) });
            let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
            let reserve = {
                let (db, pk) = (Arc::clone(&db), pubkey_hex.clone());
                move || match kind {
                    SlashableKind::Block { slot } => {
                        db.reserve_block(&pk, slot, Some(hex::encode(root)), &GVR)
                    }
                    SlashableKind::Attestation { source_epoch, target_epoch } => db
                        .reserve_attestation(
                            &pk,
                            source_epoch,
                            target_epoch,
                            Some(hex::encode(root)),
                            &GVR,
                        ),
                }
            };
            let earlier = reserve().expect("earlier reserve");
            assert!(earlier.inserted, "{kind:?}: the earlier sign inserted the row");
            let label = reservation_metric_kind(earlier.kind);

            let mut session = session_for_reserve(
                signer,
                &pubkey,
                root,
                Duration::from_secs(4),
                TimeoutPolicy::DiscardStagedRow,
                None,
                Arc::clone(&db),
                Arc::new(NoopSignHooks),
            );
            session.admission = crate::CapturedAdmission::Missing { revokes: true };
            session.duty = kind.signing_duty();
            let resign_inserted = Arc::new(AtomicBool::new(true));
            let seen = Arc::clone(&resign_inserted);
            let result = session.reserve_then_sign(move || {
                let reservation = reserve()?;
                seen.store(reservation.inserted, Ordering::SeqCst);
                Ok(reservation)
            });

            assert!(
                !resign_inserted.load(Ordering::SeqCst),
                "{kind:?}: the identical re-sign reserves as inserted: false"
            );
            assert!(
                matches!(result, Err(SigningGateError::BeaconAdmissionRevoked)),
                "{kind:?}: expected BeaconAdmissionRevoked, got {result:?}"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0, "{kind:?}: BLS must not be reached");
            assert_eq!(
                slashing_rows(&db, &pubkey_hex, kind),
                1,
                "{kind:?}: the earlier identical row must stay"
            );
            assert_eq!(
                reconcile_count(&db, label, reconcile_outcome::NOT_APPLICABLE),
                1,
                "{kind:?}: rvc_slashing_reconcile_total{{kind={label},outcome=not_applicable}}"
            );
        }
    }

    /// TimeoutPolicy has no Default (compile-time contract documented via explicit use).
    #[test]
    fn test_timeout_policy_variants_are_distinct() {
        assert_ne!(TimeoutPolicy::DiscardStagedRow, TimeoutPolicy::RetainStagedRow);
    }

    // ── ARCH-5i: reserve_then_sign (additive sibling; now production) ──────────

    use slashing::{BlockSlashingViolation, CommittedReservation};

    /// Signer that, when invoked, queries the slashing DB from another thread.
    /// Under `stage_then_sign` that query blocks (mutex held, row not committed).
    /// Under `reserve_then_sign` it must complete and see the reserved row.
    struct PeekingSigner {
        inner: LocalSigner,
        db: Arc<SlashingDb>,
        pubkey_hex: String,
        saw_row: Arc<AtomicBool>,
        query_ok: Arc<AtomicBool>,
    }

    #[async_trait]
    impl Signer for PeekingSigner {
        async fn sign(
            &self,
            signing_root: &Root,
            pubkey: &[u8; 48],
        ) -> Result<Signature, SigningError> {
            let db = Arc::clone(&self.db);
            let pubkey_hex = self.pubkey_hex.clone();
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            std::thread::spawn(move || {
                let _ = tx.send(db.get_blocks(&pubkey_hex));
            });
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(Ok(blocks)) => {
                    self.query_ok.store(true, Ordering::SeqCst);
                    self.saw_row.store(blocks.len() == 1, Ordering::SeqCst);
                }
                Ok(Err(_)) | Err(_) => {
                    self.query_ok.store(false, Ordering::SeqCst);
                    self.saw_row.store(false, Ordering::SeqCst);
                }
            }
            self.inner.sign(signing_root, pubkey).await
        }
        fn public_keys(&self) -> Vec<[u8; 48]> {
            self.inner.public_keys()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn session_for_reserve(
        signer: Arc<dyn Signer>,
        pubkey: &PublicKey,
        signing_root: Root,
        sign_timeout: Duration,
        policy: TimeoutPolicy,
        policy_recheck: Option<Arc<dyn Fn() -> TimeoutPolicy + Send + Sync>>,
        slashing_db: Arc<SlashingDb>,
        hooks: Arc<dyn SignHooks>,
    ) -> SlashableSignSession {
        let pubkey_bytes = pubkey.to_bytes();
        SlashableSignSession {
            handle: tokio::runtime::Handle::current(),
            signer,
            pubkey_bytes,
            pubkey_hex: hex::encode(pubkey_bytes),
            signing_root,
            sign_timeout,
            policy,
            policy_recheck,
            hooks,
            metrics: Arc::new(SignerMetrics::for_test()),
            op_name: "test_reserve_then_sign",
            slashing_db,
            client_cn: "test".to_string(),
            gvr: GVR,
            fork_name: None,
            enablement: Arc::new(crate::AlwaysEnabled),
            admission: crate::CapturedAdmission::Missing { revokes: false },
            duty: doppelganger::SigningDuty::Block,
            store: None,
        }
    }

    async fn run_reserve_then_sign<F>(
        session: SlashableSignSession,
        reserve: F,
    ) -> Result<Vec<u8>, SigningGateError>
    where
        F: FnOnce() -> Result<CommittedReservation, SlashingError> + Send + 'static,
    {
        tokio::task::spawn_blocking(move || session.reserve_then_sign(reserve))
            .await
            .expect("reserve_then_sign join")
    }

    /// RED against `stage_then_sign`: the row is committed and the mutex is
    /// released before the backend is contacted (ADR-005).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_reserve_then_sign_commits_before_the_sign_is_attempted() {
        let sk = SecretKey::generate();
        let pubkey = sk.public_key();
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let mut km = KeyManager::new();
        km.insert(sk);
        let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
        let saw_row = Arc::new(AtomicBool::new(false));
        let query_ok = Arc::new(AtomicBool::new(false));
        let signer: Arc<dyn Signer> = Arc::new(PeekingSigner {
            inner: LocalSigner::new(km),
            db: Arc::clone(&db),
            pubkey_hex: pubkey_hex.clone(),
            saw_row: Arc::clone(&saw_row),
            query_ok: Arc::clone(&query_ok),
        });
        let signing_root: Root = [0xa1; 32];
        let session = session_for_reserve(
            signer,
            &pubkey,
            signing_root,
            Duration::from_secs(4),
            TimeoutPolicy::DiscardStagedRow,
            None,
            Arc::clone(&db),
            Arc::new(NoopSignHooks),
        );
        let db_r = Arc::clone(&db);
        let pk = pubkey_hex.clone();
        let result = run_reserve_then_sign(session, move || {
            db_r.reserve_block(&pk, 21, Some(hex::encode(signing_root)), &GVR)
        })
        .await;

        assert!(result.is_ok(), "sign must succeed: {result:?}");
        assert!(
            query_ok.load(Ordering::SeqCst),
            "DB query from the signer thread must complete; mutex must not still be held"
        );
        assert!(
            saw_row.load(Ordering::SeqCst),
            "reserved row must already be visible when the sign is attempted"
        );
        let blocks = db.get_blocks(&pubkey_hex).expect("get_blocks");
        assert_eq!(blocks.len(), 1, "success leaves the already-committed row: {blocks:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_reserve_failure_returns_commit_failed_not_slashing_blocked() {
        let sk = SecretKey::generate();
        let (pubkey, signer) = make_local(sk);
        let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
        let signing_root: Root = [0xa2; 32];

        db.fail_next_commits(1);
        let session = session_for_reserve(
            Arc::clone(&signer),
            &pubkey,
            signing_root,
            Duration::from_secs(4),
            TimeoutPolicy::DiscardStagedRow,
            None,
            Arc::clone(&db),
            Arc::new(NoopSignHooks),
        );
        let db_r = Arc::clone(&db);
        let pk = hex::encode(pubkey.to_bytes());
        let err = run_reserve_then_sign(session, move || {
            db_r.reserve_block(&pk, 3, Some(hex::encode(signing_root)), &GVR)
        })
        .await
        .expect_err("reserve commit inject must fail");

        match &err {
            SigningGateError::CommitFailed { signing_root: r, source } => {
                assert_eq!(*r, signing_root);
                assert!(
                    source.is_reserve_commit_failure(),
                    "source must be ReserveCommitFailed, got: {source:?}"
                );
            }
            SigningGateError::SlashingBlocked(_) => {
                panic!("reserve commit failure must NOT be SlashingBlocked")
            }
            other => panic!("expected CommitFailed, got: {other:?}"),
        }
        assert!(
            db.get_blocks(&hex::encode(pubkey.to_bytes())).expect("query").is_empty(),
            "failed reserve must leave no row"
        );

        let session = session_for_reserve(
            signer,
            &pubkey,
            signing_root,
            Duration::from_secs(4),
            TimeoutPolicy::DiscardStagedRow,
            None,
            Arc::clone(&db),
            Arc::new(NoopSignHooks),
        );
        let err = run_reserve_then_sign(session, || {
            Err(SlashingError::SlashableBlock(BlockSlashingViolation::DoubleBlockProposal {
                slot: 3,
            }))
        })
        .await
        .expect_err("rule violation must fail");
        assert!(
            matches!(err, SigningGateError::SlashingBlocked(_)),
            "rule violation stays SlashingBlocked, got {err:?}"
        );
    }

    /// SEC-1: Discard → Retain between reserve and sign means "do not reconcile"
    /// — the row already exists. fail_closed_max is unchanged (Retain wins).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_policy_upgrade_between_reserve_and_sign_retains_the_row() {
        assert_eq!(
            TimeoutPolicySource::fail_closed_max(
                TimeoutPolicy::DiscardStagedRow,
                TimeoutPolicy::RetainStagedRow,
            ),
            TimeoutPolicy::RetainStagedRow,
            "fail_closed_max merge must stay Retain-wins"
        );

        let sk = SecretKey::generate();
        let (pubkey, signer) = make_slow(sk, SIGNER_SLEEP);
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
        let signing_root: Root = [0xa3; 32];
        let session = session_for_reserve(
            signer,
            &pubkey,
            signing_root,
            TEST_TIMEOUT,
            TimeoutPolicy::DiscardStagedRow,
            Some(Arc::new(|| TimeoutPolicy::RetainStagedRow)),
            Arc::clone(&db),
            Arc::new(NoopSignHooks),
        );
        let db_r = Arc::clone(&db);
        let pk = pubkey_hex.clone();
        let result = run_reserve_then_sign(session, move || {
            db_r.reserve_block(&pk, 31, Some(hex::encode(signing_root)), &GVR)
        })
        .await;

        assert!(
            matches!(result, Err(SigningGateError::SigningFailed(ref m)) if m.contains("timed out")),
            "expected timeout error, got {result:?}"
        );
        let blocks = db.get_blocks(&pubkey_hex).expect("get_blocks");
        assert_eq!(blocks.len(), 1, "Discard→Retain upgrade must not reconcile; found {blocks:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_reserve_then_sign_timeout_discard_reconciles() {
        let sk = SecretKey::generate();
        let (pubkey, signer) = make_slow(sk, SIGNER_SLEEP);
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
        let signing_root: Root = [0xa4; 32];
        let session = session_for_reserve(
            signer,
            &pubkey,
            signing_root,
            TEST_TIMEOUT,
            TimeoutPolicy::DiscardStagedRow,
            None,
            Arc::clone(&db),
            Arc::new(NoopSignHooks),
        );
        let db_r = Arc::clone(&db);
        let pk = pubkey_hex.clone();
        let result = run_reserve_then_sign(session, move || {
            db_r.reserve_block(&pk, 33, Some(hex::encode(signing_root)), &GVR)
        })
        .await;
        assert!(
            matches!(result, Err(SigningGateError::SigningFailed(ref m)) if m.contains("timed out")),
            "expected timeout, got {result:?}"
        );
        let blocks = db.get_blocks(&pubkey_hex).expect("get_blocks");
        assert!(blocks.is_empty(), "Discard timeout must reconcile the reserved row: {blocks:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_reserve_then_sign_ambiguous_discard_reconciles() {
        let pubkey = SecretKey::generate().public_key();
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
        let signing_root: Root = [0xa7; 32];
        let session = session_for_reserve(
            Arc::new(RemoteFailSigner),
            &pubkey,
            signing_root,
            Duration::from_secs(4),
            TimeoutPolicy::DiscardStagedRow,
            None,
            Arc::clone(&db),
            Arc::new(NoopSignHooks),
        );
        let db_r = Arc::clone(&db);
        let pk = pubkey_hex.clone();
        let result = run_reserve_then_sign(session, move || {
            db_r.reserve_block(&pk, 39, Some(hex::encode(signing_root)), &GVR)
        })
        .await;
        assert!(
            matches!(result, Err(SigningGateError::SigningFailed(_))),
            "ambiguous error must surface, got {result:?}"
        );
        let blocks = db.get_blocks(&pubkey_hex).expect("get_blocks");
        assert!(blocks.is_empty(), "Discard ambiguous must reconcile: {blocks:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_reserve_then_sign_ambiguous_retain_does_not_reconcile() {
        let pubkey = SecretKey::generate().public_key();
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
        let signing_root: Root = [0xa8; 32];
        let session = session_for_reserve(
            Arc::new(RemoteFailSigner),
            &pubkey,
            signing_root,
            Duration::from_secs(4),
            TimeoutPolicy::RetainStagedRow,
            None,
            Arc::clone(&db),
            Arc::new(NoopSignHooks),
        );
        let db_r = Arc::clone(&db);
        let pk = pubkey_hex.clone();
        let result = run_reserve_then_sign(session, move || {
            db_r.reserve_block(&pk, 41, Some(hex::encode(signing_root)), &GVR)
        })
        .await;
        assert!(
            matches!(result, Err(SigningGateError::SigningFailed(_))),
            "ambiguous error must surface, got {result:?}"
        );
        let blocks = db.get_blocks(&pubkey_hex).expect("get_blocks");
        assert_eq!(blocks.len(), 1, "Retain ambiguous must not reconcile: {blocks:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_reserve_then_sign_unambiguous_reconciles_under_both_policies() {
        for policy in [TimeoutPolicy::DiscardStagedRow, TimeoutPolicy::RetainStagedRow] {
            let pubkey = SecretKey::generate().public_key();
            let pubkey_hex = hex::encode(pubkey.to_bytes());
            let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
            let signing_root: Root = [0xa5; 32];
            struct LocalReject;
            #[async_trait]
            impl Signer for LocalReject {
                async fn sign(
                    &self,
                    _signing_root: &Root,
                    _pubkey: &[u8; 48],
                ) -> Result<Signature, SigningError> {
                    Err(SigningError::LocalRejected("gRPC raw-root".into()))
                }
                fn public_keys(&self) -> Vec<[u8; 48]> {
                    vec![]
                }
            }
            let session = session_for_reserve(
                Arc::new(LocalReject),
                &pubkey,
                signing_root,
                Duration::from_secs(4),
                policy,
                None,
                Arc::clone(&db),
                Arc::new(NoopSignHooks),
            );
            let db_r = Arc::clone(&db);
            let pk = pubkey_hex.clone();
            let result = run_reserve_then_sign(session, move || {
                db_r.reserve_block(&pk, 35, Some(hex::encode(signing_root)), &GVR)
            })
            .await;
            assert!(
                matches!(result, Err(SigningGateError::SigningFailed(_))),
                "unambiguous no-signature must surface the original error, got {result:?} ({policy:?})"
            );
            let blocks = db.get_blocks(&pubkey_hex).expect("get_blocks");
            assert!(
                blocks.is_empty(),
                "unambiguous-no-signature must reconcile under {policy:?}; found {blocks:?}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_reserve_then_sign_unambiguous_failed_reconcile_returns_original_error() {
        let pubkey = SecretKey::generate().public_key();
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let db = Arc::new(SlashingDb::open_in_memory().expect("db"));
        let signing_root: Root = [0xa6; 32];
        struct MissingKey;
        #[async_trait]
        impl Signer for MissingKey {
            async fn sign(
                &self,
                _signing_root: &Root,
                _pubkey: &[u8; 48],
            ) -> Result<Signature, SigningError> {
                Err(SigningError::KeyNotFound("absent".into()))
            }
            fn public_keys(&self) -> Vec<[u8; 48]> {
                vec![]
            }
        }
        let session = session_for_reserve(
            Arc::new(MissingKey),
            &pubkey,
            signing_root,
            Duration::from_secs(4),
            TimeoutPolicy::DiscardStagedRow,
            None,
            Arc::clone(&db),
            Arc::new(NoopSignHooks),
        );
        let db_r = Arc::clone(&db);
        let pk = pubkey_hex.clone();
        let result = run_reserve_then_sign(session, move || {
            let reserved = db_r.reserve_block(&pk, 37, Some(hex::encode(signing_root)), &GVR)?;
            db_r.fail_next_commits(1);
            Ok(reserved)
        })
        .await;
        assert!(
            matches!(result, Err(SigningGateError::KeyNotFound)),
            "Failed reconcile must still return the original KeyNotFound, got {result:?}"
        );
        let blocks = db.get_blocks(&pubkey_hex).expect("get_blocks");
        assert_eq!(
            blocks.len(),
            1,
            "Failed compensating delete retains the row (C1); found {blocks:?}"
        );
    }
}
