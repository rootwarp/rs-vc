//! rvc-signer - Validator signing with slashing protection.
//!
//! This module provides a signing service that ensures all validator
//! signatures are checked against slashing protection rules before signing.
//!
//! See the signer hierarchy doc on the `rvc-crypto` crate root for how
//! [`crypto::Signer`] / [`crypto::TypedSigner`] / [`crypto::CompositeSigner`]
//! relate to [`SignerService`] and [`SigningGate`].

#![deny(rustdoc::broken_intra_doc_links)]

mod core;
mod error;
mod fail_closed;
mod gate;
mod locks;
pub mod metrics;
mod service_util;
mod traits;

#[cfg(any(test, feature = "test-utils"))]
mod test_utils;

pub use eth_types::is_aggregator;
// SigningEnablement was relocated from rvc-signer to rvc-doppelganger (Issue 2.6)
// to allow ForwardWindowMachine to implement it without a doppelganger→signer cycle.
#[cfg(any(test, feature = "test-utils"))]
pub use core::PreReserveBarrier;
#[cfg(any(test, feature = "test-utils"))]
pub use core::StagedRow;
#[cfg(any(test, feature = "test-utils"))]
pub use core::{
    block_reserve_interval_count, clear_block_reserve_intervals, take_block_reserve_intervals,
};
pub use core::{
    sign_slashable, NonSlashableFailure, NoopSignHooks, SignHooks, SignSlashableRequest,
    SlashableKind, SlashableSignSession, StandardSlashableHooks, StartRefusal, TimeoutPolicy,
    TimeoutPolicySource, DEFAULT_SIGN_TIMEOUT,
};
pub use doppelganger::{duty_requires_beacon_admission, SigningDuty, SigningEnablement};

#[cfg(not(any(test, feature = "test-utils")))]
use crate::core::sign_nonslashable_core;

/// Revocation generation for [`with_beacon_admission`]. A missing scope fails closed.
///
/// [`Self::and_generation`] keeps every generation already attached.
/// [`Self::holds`] is false when any of them has moved, so one block duty
/// can fail closed on the main pool or the proposer pool.
#[derive(Clone, Debug)]
pub struct BeaconAdmission {
    watches: Vec<(u64, std::sync::Arc<std::sync::atomic::AtomicU64>)>,
}

impl BeaconAdmission {
    pub fn new(seen: u64, current: std::sync::Arc<std::sync::atomic::AtomicU64>) -> Self {
        Self { watches: vec![(seen, current)] }
    }

    /// Attach another pool's generation. Generations already stored stay.
    pub fn and_generation(
        mut self,
        seen: u64,
        current: std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        self.watches.push((seen, current));
        self
    }

    /// Scope over each `(seen, current)` generation of a duty fence, in order.
    ///
    /// `None` when there is no generation: an open fence installs no scope.
    /// The VC builds every admission scope from a fence through this, so a
    /// fence that watches the main pool and the proposer pool fails closed
    /// when either one moves.
    pub fn from_generations(
        generations: impl IntoIterator<Item = (u64, std::sync::Arc<std::sync::atomic::AtomicU64>)>,
    ) -> Option<Self> {
        let watches: Vec<_> = generations.into_iter().collect();
        (!watches.is_empty()).then_some(Self { watches })
    }

    pub fn holds(&self) -> bool {
        self.watches
            .iter()
            .all(|(seen, current)| current.load(std::sync::atomic::Ordering::Acquire) == *seen)
    }

    /// Scope for a process that has no beacon node. Stays public so
    /// signer-server, a different crate, can install it. The VC must not use
    /// this for a duty whose bytes came from a beacon node.
    ///
    /// The atomic is private to this value, so `holds` stays true. A missing
    /// scope still fails closed.
    pub fn unbound() -> Self {
        Self { watches: vec![(0, std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)))] }
    }
}

/// `Some` when this task installed an admission scope.
///
/// Tests read it from inside `sign_block_header` to prove both generations
/// were installed. Production builds do not compile this.
#[cfg(any(test, feature = "test-utils"))]
pub fn testing_beacon_admission_holds() -> Option<bool> {
    BEACON_ADMISSION.try_with(|admission| admission.holds()).ok()
}

#[cfg(test)]
mod beacon_admission_combined {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    use super::BeaconAdmission;

    #[test]
    fn combined_admission_fails_when_either_generation_moves() {
        let primary = Arc::new(AtomicU64::new(0));
        let also = Arc::new(AtomicU64::new(2));
        let admission =
            BeaconAdmission::new(0, Arc::clone(&primary)).and_generation(2, Arc::clone(&also));
        assert!(admission.holds());
        also.fetch_add(1, Ordering::Release);
        assert!(!admission.holds(), "the second generation must drop the scope");
        also.store(2, Ordering::Release);
        primary.fetch_add(1, Ordering::Release);
        assert!(!admission.holds(), "the primary generation must drop the scope");
    }

    #[test]
    fn and_generation_keeps_a_generation_attached_before_the_last() {
        let primary = Arc::new(AtomicU64::new(0));
        let middle = Arc::new(AtomicU64::new(1));
        let third = Arc::new(AtomicU64::new(2));
        let admission = BeaconAdmission::new(0, Arc::clone(&primary))
            .and_generation(1, Arc::clone(&middle))
            .and_generation(2, Arc::clone(&third));
        middle.fetch_add(1, Ordering::Release);
        assert!(
            !admission.holds(),
            "combining must keep a generation attached before the last one"
        );
    }

    /// #765 (P3-6): a fence with no generation gives no scope.
    #[test]
    fn from_generations_of_nothing_is_none() {
        assert!(BeaconAdmission::from_generations(Vec::new()).is_none());
    }

    /// #765 (P3-6): every generation of the fence is in the scope, not only the first.
    #[test]
    fn from_generations_keeps_every_generation() {
        let primary = Arc::new(AtomicU64::new(0));
        let second = Arc::new(AtomicU64::new(5));
        let third = Arc::new(AtomicU64::new(9));
        let admission = BeaconAdmission::from_generations([
            (0, Arc::clone(&primary)),
            (5, Arc::clone(&second)),
            (9, Arc::clone(&third)),
        ])
        .expect("three generations give a scope");
        assert!(admission.holds());
        for (moved, seen) in [(&second, 5), (&third, 9), (&primary, 0)] {
            moved.fetch_add(1, Ordering::Release);
            assert!(!admission.holds(), "a move of any generation must drop the scope");
            moved.store(seen, Ordering::Release);
            assert!(admission.holds());
        }
    }
}

tokio::task_local! {
    static BEACON_ADMISSION: BeaconAdmission;
    #[cfg(any(test, feature = "test-utils"))]
    static ADMISSION_SCOPE_REQUIRED: ();
}

pub async fn with_beacon_admission<R>(
    admission: BeaconAdmission,
    fut: impl std::future::Future<Output = R>,
) -> R {
    BEACON_ADMISSION.scope(admission, fut).await
}

/// Run `fut` as a production caller that forgot the admission scope.
///
/// `test-utils` otherwise leaves a missing scope open so existing signer
/// fixtures keep signing. A build without that feature always refuses.
#[cfg(any(test, feature = "test-utils"))]
pub async fn require_beacon_admission_scope<R>(fut: impl std::future::Future<Output = R>) -> R {
    ADMISSION_SCOPE_REQUIRED.scope((), fut).await
}

pub(crate) fn beacon_admission_revoked(duty: SigningDuty) -> bool {
    admission_revoked_by(&capture_admission(), duty)
}

/// The caller task's admission, read once so a check on another thread
/// (the slashable `spawn_blocking` body) applies the same rule.
///
/// A clone shares the live generation atomics, so a revoke after the
/// capture is still seen.
#[derive(Clone, Debug)]
pub(crate) enum CapturedAdmission {
    Scoped(BeaconAdmission),
    /// No scope on the caller task; `revokes` is the missing-scope rule there.
    Missing {
        revokes: bool,
    },
}

/// Read both admission task-locals. Call it on the task that owns them.
pub(crate) fn capture_admission() -> CapturedAdmission {
    match BEACON_ADMISSION.try_with(BeaconAdmission::clone) {
        Ok(admission) => CapturedAdmission::Scoped(admission),
        Err(_) => CapturedAdmission::Missing { revokes: missing_admission_scope_revokes() },
    }
}

/// The one admission rule for the entry, under-lock and after-reserve checks.
pub(crate) fn admission_revoked_by(captured: &CapturedAdmission, duty: SigningDuty) -> bool {
    if !duty_requires_beacon_admission(duty) {
        return false;
    }
    match captured {
        CapturedAdmission::Scoped(admission) => !admission.holds(),
        CapturedAdmission::Missing { revokes } => *revokes,
    }
}

/// The missing-scope rule. `test_utils` is whether the build has the
/// `test-utils` feature; `opted_in` is whether the caller runs under
/// `require_beacon_admission_scope`. Only a `test-utils` build that did not
/// opt in leaves a missing scope open.
const fn missing_scope_revokes(test_utils: bool, opted_in: bool) -> bool {
    !test_utils || opted_in
}

/// `test-utils` keeps existing fixtures signing unless the test opts in.
#[cfg(feature = "test-utils")]
fn missing_admission_scope_revokes() -> bool {
    missing_scope_revokes(true, ADMISSION_SCOPE_REQUIRED.try_with(|_| ()).is_ok())
}

/// A build without the `test-utils` feature has no opt-in, so a missing scope
/// always refuses.
#[cfg(not(feature = "test-utils"))]
const fn missing_admission_scope_revokes() -> bool {
    missing_scope_revokes(false, false)
}

// A build without `test-utils` evaluates the production arm here. Feature
// unification turns `test-utils` on in a workspace build of the tests, so
// only a standalone build evaluates it: the release binaries (ci.yml "Build
// host bins": `cargo build -p rvc-bin -p rvc-signer-bin`), `cargo check -p
// rvc-signer`, and the `rvc-signer-server` test build (ci.yml "Run
// signer-server DVT enumeration gate"). A signer-server test pins the
// production arm of `capture_admission` at run time.
#[cfg(not(feature = "test-utils"))]
const _: () = assert!(missing_admission_scope_revokes(), "a missing admission scope must refuse");

/// Whether a sign on this task with no admission scope is refused for a duty
/// that needs admission. Always `true` in a build without the `test-utils`
/// feature. A test in another crate reads it to know which arm of the
/// missing-scope rule its build has.
#[doc(hidden)]
#[must_use]
pub fn missing_admission_scope_refuses() -> bool {
    missing_admission_scope_revokes()
}

/// The store gate of a [`SignerService`]: `true` when the validator store
/// lets `pubkey` sign `duty`.
///
/// The VC installs the `enabled` flag of its `ValidatorStore` with
/// [`SignerService::with_store_gate`]. The signer calls it just before each
/// backend sign and again when the backend returns. A service with no store
/// gate (test fixtures) and `SigningGate` read only the doppelganger
/// detection latch at those two points.
pub type StoreGate = std::sync::Arc<dyn Fn(&[u8; 48], SigningDuty) -> bool + Send + Sync>;

pub use error::{classify, GateErrClass, SigningGateError};
pub use fail_closed::FailClosedDefault;
pub use gate::{SigningGate, AUDIT_CN_DEFAULT};
pub use locks::ValidatorLockMap;
pub use metrics::SignerMetrics;
/// Shared duty-crate helpers (circuit breaker, …). Home for types that must not
/// create peer domain edges (block-service must not depend on builder for this).
pub use service_util::CircuitBreakerState;
pub use traits::{BeaconBlockHeaderFields, ValidatorSigner};

/// Test-only stubs (`StubValidatorSigner`, `mock_sig`). Enable via `test-utils`.
#[cfg(any(test, feature = "test-utils"))]
pub use test_utils::{mock_sig, StubValidatorSigner};

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use thiserror::Error;
use tracing::{debug, error, warn};

use crypto::{
    capella_capped_fork_version, signing_root_for, signing_root_with_fork_version, CompositeSigner,
    DutyRef, PublicKey, SignContext, Signature, Signer, SigningCtx, SigningError, TypedSigner,
};
use eth_types::{
    AggregateAndProof, AttestationData, BeaconBlock, BlindedBeaconBlock, BodyForkLayout,
    BuilderRequestAuth, ContributionAndProof, ElectraAggregateAndProof, Epoch, ForkInfo, ForkName,
    ForkSchedule, PayloadAttestationData, ProposerPreferences, Root, Slot, ValidatorRegistrationV1,
    VoluntaryExit, SLOTS_PER_EPOCH,
};
use observability::logging::fields::Duty;
use observability::logging::{TruncatedPubkey, TruncatedRoot};
use slashing::{SlashingDb, SlashingError};

/// Errors that can occur during signing operations (VC / `SignerService` path).
///
/// Slashing-related variants share the D3 taxonomy documented on
/// [`error`]: **`SlashingBlocked`** (never retry different root)
/// vs **`CommitFailed`** (same-root retry safe; carries `signing_root`).
#[derive(Debug, Error)]
pub enum SignerError {
    #[error("key not found for pubkey: {0}")]
    KeyNotFound(String),

    /// Stage rejected the sign (double-vote / double-proposal / etc.).
    ///
    /// See [`error`] module docs — **SlashingBlocked** retry contract.
    ///
    /// Display intentionally omits the raw `SlashingError` (which may contain
    /// SQLite paths or lock messages on non-slashable variants). Use `source()`
    /// for the full error; slashable variants carry safe slot/epoch detail there.
    #[error("signing blocked by slashing protection")]
    SlashingBlocked(#[source] SlashingError),

    /// Sign succeeded but the slashing-DB commit failed (nothing written).
    ///
    /// See [`error`] module docs — **CommitFailed** retry contract.
    /// `signing_root` is the only root a VC caller may retry with.
    #[error("slashing-protection commit failed (no row written; same-root retry is safe)")]
    CommitFailed {
        /// Signing root that was staged (and must be used for any retry).
        signing_root: Root,
        /// Underlying slashing-DB I/O error (available via `source()`).
        #[source]
        source: SlashingError,
    },

    #[error("signing failed: {0}")]
    SigningFailed(String),

    /// The doppelganger enablement gate denied signing for this pubkey.
    ///
    /// Either the validator is not yet cleared through the monitoring window, or
    /// the pubkey is unknown to the enablement implementation (fail-closed).
    /// The store gate ([`SignerService::with_store_gate`]) also refuses with
    /// this variant. No signature. A refusal before the reservation writes no
    /// slashing-DB row; a refusal after it keeps the row this call reserved.
    #[error("signing blocked by doppelganger gate")]
    BlockedByDoppelganger,

    /// Beacon-node revocation after this duty captured chain data. No
    /// signature. A refusal after the slashing reservation deletes the row
    /// this call inserted; if that delete fails, the row is kept. A refusal
    /// after BLS returned drops the signature and keeps the row.
    #[error("signing blocked: beacon node admission revoked")]
    BeaconAdmissionRevoked,

    /// This signer cannot produce a signature for the named duty.
    ///
    /// The duty is dropped; implementations must not sign under a fallback
    /// domain. No slashing-DB row is written.
    #[error("unsupported duty: {duty}")]
    UnsupportedDuty { duty: &'static str },

    /// A self-build envelope was already reserved or signed for this slot.
    ///
    /// In-process single-flight (VC-only; SignRoot has no slot). Not a
    /// slashing-DB event. Timeout, remote errors, and a dropped sign future
    /// retain the reservation so a retry cannot produce a second signature.
    #[error("execution payload envelope already signed for slot {slot}")]
    EnvelopeSlotAlreadySigned { slot: Slot },
}

impl SignerError {
    /// Taxonomy-level check for **commit-failure same-root retry** only.
    ///
    /// - `CommitFailed` → `true` only when `proposed_root` equals the carried root.
    /// - `SlashingBlocked` → always `false` here (conservative; does not encode
    ///   EIP-3076 same-root re-sign after a prior successful commit — that is a
    ///   separate stage check on retry).
    /// - Other variants → `false`.
    ///
    /// Not a general oracle for stage I/O recoverability: non-slashable stage
    /// errors also map to `SlashingBlocked` and refuse via this helper.
    pub fn permits_retry_with_root(&self, proposed_root: &Root) -> bool {
        match self {
            Self::CommitFailed { signing_root, .. } => signing_root == proposed_root,
            Self::SlashingBlocked(_) => false,
            _ => false,
        }
    }
}

/// Truncates an error message body to at most `max` bytes, appending
/// "... (truncated)" if the message exceeds the limit.
///
/// The cut point is adjusted to the highest valid UTF-8 character boundary
/// that is ≤ `max` bytes, so the result is always a valid `String` even when
/// `msg` contains multi-byte Unicode sequences.
fn truncate_error_body(msg: &str, max: usize) -> String {
    if msg.len() <= max {
        msg.to_string()
    } else {
        // Walk back from `max` to find a valid char boundary.
        let safe = (0..=max).rev().find(|&i| msg.is_char_boundary(i)).unwrap_or(0);
        format!("{}... (truncated)", &msg[..safe])
    }
}

impl From<SigningError> for SignerError {
    fn from(e: SigningError) -> Self {
        // Issue 8.4: increment at classifying call sites (`record_signing_error`),
        // not here. A `From` impl is a pure conversion; recording here would
        // double-count `Backend(e).into()` and fire on `#[cfg(test)]` `.into()`.
        match e {
            SigningError::KeyNotFound(pk) => SignerError::KeyNotFound(pk),
            SigningError::LocalRejected(msg) => {
                SignerError::SigningFailed(truncate_error_body(&msg, 200))
            }
            SigningError::RemoteSignerError(msg) => {
                SignerError::SigningFailed(truncate_error_body(&msg, 200))
            }
            SigningError::InvalidRemoteSignature => {
                SignerError::SigningFailed("remote signer returned invalid signature".to_string())
            }
            e @ SigningError::RemoteResponseTooLarge { .. } => {
                SignerError::SigningFailed(e.to_string())
            }
            SigningError::UnsupportedSigningType(msg) => {
                SignerError::SigningFailed(format!("unsupported remote signing type: {msg}"))
            }
            SigningError::UnsupportedDuty { duty } => SignerError::UnsupportedDuty { duty },
            SigningError::SignerLacksGloasSupport { rpc, details } => {
                SignerError::SigningFailed(truncate_error_body(
                    &format!("signer does not support Gloas duties ({rpc}): {details}"),
                    200,
                ))
            }
        }
    }
}

/// Audit CN recorded by [`slashing::PubkeyScopedDb`] on the VC slashable path.
const AUDIT_CN_VC: &str = "local-vc";

/// How the composite routes a pubkey — drives fail-closed [`TimeoutPolicy`].
///
/// Only a **proven in-process local** key (and not also remote) may discard a
/// staged row on timeout. Remote, dual-routed, or unresolvable keys retain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    /// Local keystore / dynamic local only — discard staged row on timeout.
    InProcess,
    /// HTTP Web3Signer or gRPC remote — retain staged row on timeout / ambiguous errors.
    Remote,
    /// Neither local-only nor clearly remote (missing or dual-registered) — fail closed.
    Unknown,
}

/// How `composite` routes `pk`. **Fail-closed:** only a local-only key is
/// [`BackendKind::InProcess`].
///
/// The one classifier behind [`SignerService::backend_kind`] and the SEC-1
/// policy closure. A free function, so the `'static` closure can call it
/// without capturing the service.
fn classify_backend(composite: &CompositeSigner, pk: &[u8; 48]) -> BackendKind {
    let local = composite.has_local_key(pk);
    let remote = composite.has_grpc_remote(pk) || composite.has_remote_key(pk);
    match (local, remote) {
        (true, false) => BackendKind::InProcess,
        (false, true) => BackendKind::Remote,
        // Dual-registered or unregistered: cannot prove in-process drop is safe.
        _ => BackendKind::Unknown,
    }
}

/// Per-method inputs of [`SignerService::sign_slashable_vc`].
///
/// Owned values only, so the `async_trait` futures stay `Send`.
struct VcSlashable {
    /// Taken after admission; the completion debug measures from here.
    started: Instant,
    pubkey_hex: String,
    op_name: &'static str,
    /// `signing_type` of the completion debug line.
    signing_type: &'static str,
    hooks: StandardSlashableHooks,
    kind: SlashableKind,
    fork_name: ForkName,
    signing_root: Root,
    typed: Option<TypedSignFactory>,
}

/// Service that combines signing through CompositeSigner with slashing protection.
///
/// Record-then-sign order is mandated by Ethereum consensus spec (phase0/validator.md):
/// "Save a record to hard disk ... Generate and broadcast."
/// The per-validator mutex prevents TOCTOU between concurrent signing requests.
///
/// # Gate integration (SEC-2a)
///
/// Every duty-signing method consults [`SigningEnablement::is_signing_enabled`]
/// **before** the slashing stage (or, for non-slashable duties, before the BLS
/// sign).  A closed gate at that point returns
/// [`SignerError::BlockedByDoppelganger`] with no slashing-DB row written; a
/// detection after the reservation also returns it and keeps the reserved row.
/// The default enablement is fail-closed (unknown / un-wired keys are
/// refused).  Wire a real implementation (e.g.
/// `ForwardWindowMachine` in SEC-2b) via [`SignerService::with_enablement`].
///
/// Slashable paths (`sign_block` / `sign_attestation`) delegate to
/// [`sign_slashable`]: outer enablement and admission → per-validator lock →
/// enablement and admission re-check under lock → [`slashing::PubkeyScopedDb`]
/// reserve → doppelganger detection and admission check → timed sign → commit/discard
/// per per-pubkey [`TimeoutPolicy`] (fail-closed retain for remote/unknown).
/// Metrics use [`StandardSlashableHooks`] (same families as the gate).
///
/// Non-slashable paths: `ensure_duty_enabled` then
/// `sign_nonslashable_core` (timeout + uniform classification). They take
/// no per-validator lock and write no slashing-DB row. VC-specific `debug!`
/// timing stays in the wrapper.
pub struct SignerService {
    signer: Arc<CompositeSigner>,
    /// BLS backend used by slashable and non-slashable sign paths.
    ///
    /// Defaults to the same [`CompositeSigner`] as [`Self::signer`]. Tests may
    /// inject a slow/failing backend via [`Self::with_sign_backend`] without
    /// replacing key-management APIs on the composite.
    sign_backend: Arc<dyn Signer>,
    slashing_db: Arc<SlashingDb>,
    validator_locks: ValidatorLockMap,
    enablement: Arc<dyn SigningEnablement>,
    /// Maximum wall-clock duration allowed for a single BLS sign (slashable + non-slashable).
    ///
    /// Expiry returns `Err(SigningFailed("signer timed out"))`. Defaults to 4s.
    /// On retain policies the staged slashing row is **committed**, not discarded.
    sign_timeout: Duration,
    /// In-process single-flight for self-build envelope roots (not slashable).
    ///
    /// Per-slot uniqueness is VC-only: SignRoot/PartialSignRoot carry no slot.
    envelope_slots: parking_lot::Mutex<HashMap<([u8; 48], Slot), EnvelopeSlotState>>,
    /// Test-only park between the under-lock enablement and admission
    /// re-checks and reserve.
    ///
    /// Compiled out unless this crate is built as a test or with `test-utils`.
    /// Release `rvc-bin` does not enable that feature.
    #[cfg(any(test, feature = "test-utils"))]
    pre_reserve_barrier: parking_lot::Mutex<Option<Arc<dyn core::PreReserveBarrier>>>,
    /// Test-only park before [`Self::ensure_duty_enabled`].
    #[cfg(any(test, feature = "test-utils"))]
    admission_barrier: parking_lot::Mutex<Option<Arc<dyn core::PreReserveBarrier>>>,
    /// Test-only park after the non-slashable enablement check, before the backend.
    #[cfg(any(test, feature = "test-utils"))]
    nonslashable_barrier: parking_lot::Mutex<Option<Arc<dyn core::PreReserveBarrier>>>,
    /// The validator store gate. With `None` (the default), the sign-start
    /// check reads only the doppelganger detection latch.
    store_gate: Option<StoreGate>,
    metrics: Arc<SignerMetrics>,
}

/// Per-slot envelope reservation. In-flight is refused the same as signed so
/// two concurrent calls cannot produce two signatures for one slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvelopeSlotState {
    InFlight,
    Signed,
}

/// Drop retains the slot (timeout / remote / cancelled future may still sign).
/// [`Self::release`] only for unambiguous no-signature errors.
struct EnvelopeSlotGuard<'a> {
    slots: &'a parking_lot::Mutex<HashMap<([u8; 48], Slot), EnvelopeSlotState>>,
    key: ([u8; 48], Slot),
    release: bool,
}

impl<'a> EnvelopeSlotGuard<'a> {
    fn reserve(
        slots: &'a parking_lot::Mutex<HashMap<([u8; 48], Slot), EnvelopeSlotState>>,
        pk: [u8; 48],
        slot: Slot,
    ) -> Result<Self, SignerError> {
        let key = (pk, slot);
        let mut map = slots.lock();
        if map.contains_key(&key) {
            return Err(SignerError::EnvelopeSlotAlreadySigned { slot });
        }
        map.insert(key, EnvelopeSlotState::InFlight);
        Ok(Self { slots, key, release: false })
    }

    fn release(&mut self) {
        self.release = true;
    }
}

impl Drop for EnvelopeSlotGuard<'_> {
    fn drop(&mut self) {
        let mut map = self.slots.lock();
        if self.release {
            if map.get(&self.key) == Some(&EnvelopeSlotState::InFlight) {
                map.remove(&self.key);
            }
        } else {
            map.insert(self.key, EnvelopeSlotState::Signed);
        }
    }
}

fn envelope_slot_is_unambiguous_no_signature(err: &SignerError) -> bool {
    matches!(
        err,
        SignerError::KeyNotFound(_)
            | SignerError::BlockedByDoppelganger
            | SignerError::BeaconAdmissionRevoked
            | SignerError::UnsupportedDuty { .. }
    )
}

/// Fail-closed enablement used when no `with_enablement` was provided.
///
/// Denies every pubkey, matching
/// `<bool as FailClosedDefault>::default_when_unknown() == false` (PRD §6.3).
struct FailClosedEnablement;

impl SigningEnablement for FailClosedEnablement {
    fn is_signing_enabled(&self, _pubkey: &PublicKey) -> bool {
        <bool as FailClosedDefault>::default_when_unknown()
    }

    fn voluntary_exit_only(&self) -> bool {
        false
    }

    fn blocked_by_doppelganger(&self, _pubkey: &PublicKey) -> bool {
        false
    }
}

/// Offline CLI exit enablement. Permits exactly one pubkey, and only a
/// voluntary exit.
///
/// `rvc voluntary-exit` and `rvc prepare-exit` are offline tools. A voluntary
/// exit is not slashable, so that path is not doppelganger-gated. The type is
/// named so it cannot be confused with the test-only always-enabled helper
/// or with `DoppelgangerDisabledByOperator` (every pubkey). Installing it does
/// not unlock attestations, blocks, or other duties: [`voluntary_exit_only`]
/// is true, and [`signing_allowed`] refuses those paths.
///
/// [`voluntary_exit_only`]: SigningEnablement::voluntary_exit_only
/// [`signing_allowed`]: doppelganger::signing_allowed
pub struct OfflineExitEnablement {
    pubkey: PublicKey,
}

impl OfflineExitEnablement {
    /// Permit a voluntary exit only for `pubkey`.
    #[must_use]
    pub fn new(pubkey: &PublicKey) -> Self {
        Self { pubkey: pubkey.clone() }
    }
}

impl SigningEnablement for OfflineExitEnablement {
    fn is_signing_enabled(&self, pubkey: &PublicKey) -> bool {
        pubkey == &self.pubkey
    }

    fn voluntary_exit_only(&self) -> bool {
        true
    }

    fn blocked_by_doppelganger(&self, _pubkey: &PublicKey) -> bool {
        false
    }
}

#[cfg(test)]
mod offline_exit_enablement_tests {
    use super::{OfflineExitEnablement, SigningEnablement};
    use crypto::SecretKey;

    #[test]
    fn test_offline_exit_enablement_refuses_other_pubkeys() {
        let allowed = SecretKey::generate().public_key();
        let other = SecretKey::generate().public_key();
        let third = SecretKey::generate().public_key();
        let gate = OfflineExitEnablement::new(&allowed);

        assert!(gate.is_signing_enabled(&allowed));
        assert!(!gate.is_signing_enabled(&other));
        assert!(!gate.is_signing_enabled(&third));
        assert!(gate.voluntary_exit_only());
        assert!(doppelganger::signing_allowed(
            &gate,
            &allowed,
            doppelganger::SigningDuty::VoluntaryExit
        ));
        assert!(!doppelganger::signing_allowed(
            &gate,
            &allowed,
            doppelganger::SigningDuty::RandaoReveal
        ));
        assert!(!doppelganger::signing_allowed(
            &gate,
            &other,
            doppelganger::SigningDuty::VoluntaryExit
        ));
    }

    /// The pubkey match must not open a slashable duty or another non-slashable duty.
    #[tokio::test]
    async fn test_offline_exit_enablement_signs_only_a_voluntary_exit() {
        use crypto::{CompositeSigner, KeyManager, LocalSigner};
        use eth_types::{AttestationData, Checkpoint, ForkSchedule, VoluntaryExit};
        use slashing::SlashingDb;

        use super::{OfflineExitEnablement, SignerError, SignerService, ValidatorSigner};

        let secret_key = crypto::SecretKey::generate();
        let pubkey = secret_key.public_key();
        let mut manager = KeyManager::new();
        manager.insert(secret_key);
        let composite = std::sync::Arc::new(CompositeSigner::new(LocalSigner::new(manager)));
        let slashing_db = std::sync::Arc::new(SlashingDb::open_in_memory().expect("memory db"));
        let service = SignerService::for_test(composite, slashing_db)
            .with_enablement(std::sync::Arc::new(OfflineExitEnablement::new(&pubkey)));

        let schedule = ForkSchedule {
            genesis_fork_version: [0x10, 0, 0, 0],
            altair_fork_epoch: 10,
            altair_fork_version: [0x11, 0, 0, 0],
            bellatrix_fork_epoch: 20,
            bellatrix_fork_version: [0x12, 0, 0, 0],
            capella_fork_epoch: 30,
            capella_fork_version: [0x13, 0, 0, 0],
            deneb_fork_epoch: 40,
            deneb_fork_version: [0x14, 0, 0, 0],
            electra_fork_epoch: 50,
            electra_fork_version: [0x15, 0, 0, 0],
            fulu_fork_epoch: 60,
            fulu_fork_version: [0x16, 0, 0, 0],
            gloas_fork_epoch: u64::MAX,
            gloas_fork_version: [0x17, 0, 0, 0],
        };
        let gvr = [0xbb_u8; 32];

        let attestation = service
            .sign_attestation(
                &AttestationData {
                    slot: 1,
                    index: 0,
                    beacon_block_root: [0; 32],
                    source: Checkpoint { epoch: 0, root: [0; 32] },
                    target: Checkpoint { epoch: 1, root: [0; 32] },
                },
                &pubkey,
                &schedule,
                &gvr,
            )
            .await;
        assert!(
            matches!(attestation, Err(SignerError::BlockedByDoppelganger)),
            "attestation must stay gated, got {attestation:?}"
        );

        let randao = service.sign_randao_reveal(1, &pubkey, &schedule, &gvr).await;
        assert!(
            matches!(randao, Err(SignerError::BlockedByDoppelganger)),
            "randao must stay gated, got {randao:?}"
        );

        let exit = VoluntaryExit { epoch: 55, validator_index: 1 };
        service
            .sign_voluntary_exit(&exit, &pubkey, &schedule, &gvr)
            .await
            .expect("voluntary exit is the only duty this enablement unlocks");
    }
}

/// Enablement that permits every pubkey.
///
/// **Test / test-utils only.** Gated by `cfg(any(test, feature = "test-utils"))`
/// so production dependency lines cannot import it without an explicit feature.
/// Do **not** wire this into production `build_signer` / `main.rs`. SEC-2b
/// operator opt-out must use a distinctly named type (e.g.
/// `DoppelgangerDisabledByOperator`), not this helper.
#[cfg(any(test, feature = "test-utils"))]
#[doc(hidden)]
pub struct AlwaysEnabled;

#[cfg(any(test, feature = "test-utils"))]
impl SigningEnablement for AlwaysEnabled {
    fn is_signing_enabled(&self, _pubkey: &PublicKey) -> bool {
        true
    }

    fn voluntary_exit_only(&self) -> bool {
        false
    }

    fn blocked_by_doppelganger(&self, _pubkey: &PublicKey) -> bool {
        false
    }
}

/// Convenience constructor for [`AlwaysEnabled`].
///
/// Available only under `cfg(test)` or the `test-utils` feature.
#[cfg(any(test, feature = "test-utils"))]
#[doc(hidden)]
#[must_use]
pub fn always_enabled() -> Arc<dyn SigningEnablement> {
    Arc::new(AlwaysEnabled)
}

/// One-shot factory invoked inside the existing timeout envelope.
type TypedSignFut = Pin<Box<dyn Future<Output = Result<Signature, SigningError>> + Send>>;
type TypedSignFactory = Box<dyn FnOnce() -> TypedSignFut + Send>;

/// Adapts a typed gRPC or Web3Signer sign into [`Signer::sign`] so
/// slashable/non-slashable cores keep their lock / stage / timeout path.
/// Verifies the signature against the staged `signing_root` before returning.
struct TypedSignAdapter {
    factory: parking_lot::Mutex<Option<TypedSignFactory>>,
    expected_root: Root,
    pubkey: PublicKey,
}

#[async_trait]
impl Signer for TypedSignAdapter {
    async fn sign(
        &self,
        signing_root: &Root,
        _pubkey: &[u8; 48],
    ) -> Result<Signature, SigningError> {
        if signing_root != &self.expected_root {
            return Err(SigningError::LocalRejected(
                "typed sign adapter: signing_root mismatch".to_string(),
            ));
        }
        let factory = self.factory.lock().take().ok_or_else(|| {
            SigningError::LocalRejected("typed sign adapter: already consumed".to_string())
        })?;
        let sig = factory().await?;
        if sig.verify(&self.pubkey, signing_root).is_err() {
            return Err(SigningError::InvalidRemoteSignature);
        }
        Ok(sig)
    }

    fn public_keys(&self) -> Vec<[u8; 48]> {
        vec![self.pubkey.to_bytes()]
    }
}

fn typed_remote_raw_root_rejected() -> TypedSignFactory {
    Box::new(|| {
        Box::pin(async {
            Err(SigningError::LocalRejected(
                "raw-root signing is not supported for gRPC or Web3Signer remote signers; \
                 use TypedSigner::sign_block / sign_attestation / etc."
                    .to_string(),
            ))
        })
    })
}

fn sign_context_at_epoch(
    pubkey: PublicKey,
    fork_schedule: &ForkSchedule,
    genesis_validators_root: Root,
    epoch: Epoch,
) -> SignContext {
    let fork_name = ForkName::from_epoch(epoch, fork_schedule);
    let current_version = fork_name.fork_version(fork_schedule);
    let previous_version = fork_name.previous_fork(fork_schedule).fork_version(fork_schedule);
    SignContext::new(
        pubkey,
        ForkInfo { previous_version, current_version, genesis_validators_root },
        fork_name,
    )
}

fn sign_context_for_exit(
    pubkey: PublicKey,
    fork_schedule: &ForkSchedule,
    genesis_validators_root: Root,
    epoch: Epoch,
) -> SignContext {
    let fork_name = ForkName::from_epoch(epoch, fork_schedule);
    let current_version = capella_capped_fork_version(epoch, fork_schedule);
    let previous_version = fork_name.previous_fork(fork_schedule).fork_version(fork_schedule);
    SignContext::new(
        pubkey,
        ForkInfo { previous_version, current_version, genesis_validators_root },
        fork_name,
    )
}

/// The body must have the layout of the slot's fork.
///
/// An empty body is a header-only caller. A Gloas body has no decoder here, and
/// no signer gets it.
fn check_body_layout(
    header: &BeaconBlockHeaderFields,
    fork_name: ForkName,
) -> Result<(), SignerError> {
    let layout = fork_name.body_layout();
    if header.body_ssz.is_empty() || layout == Some(BodyForkLayout::Gloas) {
        return Ok(());
    }
    let fork = fork_name.as_ref();
    let layout = layout.ok_or_else(|| {
        SignerError::SigningFailed(format!("no block body layout for fork {fork}"))
    })?;
    let body_root = if header.is_blinded {
        eth_types::blinded_body_tree_hash_root_for_layout(&header.body_ssz, layout)
    } else {
        eth_types::body_tree_hash_root_for_layout(&header.body_ssz, layout)
    };
    body_root.map(drop).map_err(|e| {
        SignerError::SigningFailed(format!("block body does not have the {fork} layout: {e}"))
    })
}

impl SignerService {
    /// Creates a new SignerService with the provided composite signer and slashing database.
    ///
    /// The enablement gate defaults to **fail-closed**: every pubkey is refused
    /// until [`with_enablement`](Self::with_enablement) installs a real
    /// [`SigningEnablement`] (e.g. `ForwardWindowMachine` in SEC-2b).
    ///
    /// Signs use a **4-second** default timeout (matching `SigningGate`).
    /// Override with [`with_sign_timeout`](Self::with_sign_timeout).
    ///
    /// The service reports on `metrics` only.
    pub fn new(
        signer: Arc<CompositeSigner>,
        slashing_db: Arc<SlashingDb>,
        metrics: SignerMetrics,
    ) -> Self {
        // Coerce CompositeSigner → dyn Signer for the shared sign backend.
        let sign_backend: Arc<dyn Signer> = signer.clone();
        Self {
            signer,
            sign_backend,
            slashing_db,
            validator_locks: ValidatorLockMap::new(),
            enablement: Arc::new(FailClosedEnablement),
            sign_timeout: DEFAULT_SIGN_TIMEOUT,
            envelope_slots: parking_lot::Mutex::new(HashMap::new()),
            #[cfg(any(test, feature = "test-utils"))]
            pre_reserve_barrier: parking_lot::Mutex::new(None),
            #[cfg(any(test, feature = "test-utils"))]
            admission_barrier: parking_lot::Mutex::new(None),
            #[cfg(any(test, feature = "test-utils"))]
            nonslashable_barrier: parking_lot::Mutex::new(None),
            store_gate: None,
            metrics: Arc::new(metrics),
        }
    }

    /// [`Self::new`] with [`SignerMetrics::for_test`]. [`Self::metrics`] reads
    /// the counts.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn for_test(signer: Arc<CompositeSigner>, slashing_db: Arc<SlashingDb>) -> Self {
        Self::new(signer, slashing_db, SignerMetrics::for_test())
    }

    /// The metric handles that this service reports on.
    pub fn metrics(&self) -> &SignerMetrics {
        &self.metrics
    }

    /// Install a test barrier on later slashable signs.
    ///
    /// The sign waits after the under-lock enablement and admission re-checks
    /// and before reserve, while holding the per-pubkey lock. `None` clears it. Absent
    /// from production builds.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_pre_reserve_barrier(&self, barrier: Option<Arc<dyn core::PreReserveBarrier>>) {
        *self.pre_reserve_barrier.lock() = barrier;
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn pre_reserve_barrier(&self) -> Option<Arc<dyn core::PreReserveBarrier>> {
        self.pre_reserve_barrier.lock().clone()
    }

    /// Park before the outer enablement check. `None` clears it.
    ///
    /// The barrier must not call back into the enablement gate.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_admission_barrier(&self, barrier: Option<Arc<dyn core::PreReserveBarrier>>) {
        *self.admission_barrier.lock() = barrier;
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn admission_barrier(&self) -> Option<Arc<dyn core::PreReserveBarrier>> {
        self.admission_barrier.lock().clone()
    }

    /// Park after the non-slashable enablement check and before the backend.
    ///
    /// The entry and doppelganger checks have admitted the sign, and the
    /// sign-start gate and the backend have not run. `None` clears it.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn set_nonslashable_barrier(&self, barrier: Option<Arc<dyn core::PreReserveBarrier>>) {
        *self.nonslashable_barrier.lock() = barrier;
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn nonslashable_barrier(&self) -> Option<Arc<dyn core::PreReserveBarrier>> {
        self.nonslashable_barrier.lock().clone()
    }

    /// Replace the signing enablement gate (builder style).
    ///
    /// Production paths wire `ForwardWindowMachine` (SEC-2b).  Tests that need
    /// unrestricted signing use `always_enabled()` (requires `test-utils`
    /// feature or `cfg(test)`).
    #[must_use]
    pub fn with_enablement(mut self, enablement: Arc<dyn SigningEnablement>) -> Self {
        self.enablement = enablement;
        self
    }

    /// Install the validator store gate (builder style).
    ///
    /// The sign-start gate calls it just before each backend sign, and again
    /// when the backend returns. A refusal is
    /// [`SignerError::BlockedByDoppelganger`], the error of the other
    /// enablement gates. With no store gate, the sign-start check reads only
    /// the doppelganger detection latch.
    #[must_use]
    pub fn with_store_gate(mut self, gate: StoreGate) -> Self {
        self.store_gate = Some(gate);
        self
    }

    /// Override the per-sign timeout for slashable and non-slashable BLS calls.
    ///
    /// Default is 4 seconds.
    #[must_use]
    pub fn with_sign_timeout(mut self, timeout: Duration) -> Self {
        self.sign_timeout = timeout;
        self
    }

    /// Replace the BLS sign backend used by slashable and non-slashable paths.
    ///
    /// Production uses the [`CompositeSigner`] from [`Self::new`]. Available under
    /// `cfg(test)` / `test-utils` so tests can inject a slow or failing backend
    /// (timeout / error-mapping coverage) without changing key-management APIs.
    /// [`BackendKind`] / timeout policy still resolve from the composite registry.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn with_sign_backend(mut self, backend: Arc<dyn Signer>) -> Self {
        self.sign_backend = backend;
        self
    }

    /// Resolve how the composite routes `pubkey` (local vs remote vs unknown).
    ///
    /// **Fail-closed:** only a local-only key is [`BackendKind::InProcess`].
    /// Dual registration (local + remote) or missing registration is
    /// [`BackendKind::Unknown`].
    pub fn backend_kind(&self, pubkey: &PublicKey) -> BackendKind {
        classify_backend(&self.signer, &pubkey.to_bytes())
    }

    /// Map [`BackendKind`] → [`TimeoutPolicy`]. **Default is fail-closed retain.**
    ///
    /// Only [`BackendKind::InProcess`] discards on timeout; `Remote` and
    /// `Unknown` retain so late remote completion cannot double-sign.
    ///
    /// Production paths use [`Self::timeout_policy_source`] (resolve under lock).
    /// This helper is retained for tests that assert the kind→policy mapping.
    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    pub fn timeout_policy_for(&self, pubkey: &PublicKey) -> TimeoutPolicy {
        Self::timeout_policy_for_kind(self.backend_kind(pubkey))
    }

    fn timeout_policy_for_kind(kind: BackendKind) -> TimeoutPolicy {
        match kind {
            BackendKind::InProcess => TimeoutPolicy::DiscardStagedRow,
            BackendKind::Remote | BackendKind::Unknown => TimeoutPolicy::RetainStagedRow,
        }
    }

    /// Policy source that re-resolves [`BackendKind`] under the validator lock
    /// and again immediately before BLS sign (SEC-1).
    fn timeout_policy_source(&self, pubkey: &PublicKey) -> TimeoutPolicySource {
        let composite = Arc::clone(&self.signer);
        let pk_bytes = pubkey.to_bytes();
        TimeoutPolicySource::ResolveUnderLock(Arc::new(move || {
            Self::timeout_policy_for_kind(classify_backend(&composite, &pk_bytes))
        }))
    }

    /// Entry check: doppelganger enablement first, then beacon admission.
    ///
    /// Runs before any slashing reservation or BLS call, so a refusal here
    /// writes no row and produces no signature. A closed enablement returns
    /// [`SignerError::BlockedByDoppelganger`]. Otherwise a moved generation, or
    /// a missing scope where the missing-scope rule refuses, returns
    /// [`SignerError::BeaconAdmissionRevoked`] for every duty except
    /// [`SigningDuty::VoluntaryExit`].
    ///
    /// The process detection latch is read inside `signing_allowed`. Once it
    /// is stored, every later check point refuses with
    /// [`SignerError::BlockedByDoppelganger`]. A detection takes priority over
    /// an admission refusal, so a detected key reports doppelganger even when
    /// its admission also moved.
    ///
    /// Slashable signs check both again, in the same order, under the
    /// per-validator lock (after the lock wait) and after the slashing
    /// reservation. After the reservation the doppelganger check reads
    /// doppelganger detection only, and its refusal keeps the row. An
    /// admission refusal there deletes the row this call inserted; if that
    /// delete fails, the row is kept. A row from an earlier sign is never
    /// deleted.
    ///
    /// # Sign-start gate
    ///
    /// With a store gate ([`Self::with_store_gate`]), the signer checks the
    /// admission, the store gate, the admission again and the doppelganger
    /// detection latch just before the backend call, with no await between
    /// them. A detection refuses first, then a moved admission, then a store
    /// refusal. A slashable sign runs the checks after the reservation and the
    /// doppelganger check, so an admission refusal deletes the row that this
    /// call inserted. A detection or a store refusal keeps the row. With no
    /// store gate, and in `SigningGate` (signer-server), the check reads only
    /// the detection latch, at the same two points. So a detection during the
    /// backend call drops the signature on each path.
    ///
    /// - This synchronous check is the start boundary. When the store disables
    ///   the key, the admission moves or a detection latches before it, the
    ///   backend gets no call.
    /// - A change that completes after this check is a change during the
    ///   backend call. The check holds no lock, so the backend can get the
    ///   call. A request that the client has queued or sent is a backend call
    ///   in progress, also when it waits for the channel or for a retry. That
    ///   call finishes or hits the sign timeout.
    /// - When the backend returns a signature, the signer runs the same checks
    ///   again and reads the store flag and the detection latch at that time.
    ///   A refusal drops the signature, returns the refusal error and keeps a
    ///   reserved row, because the backend can have signed. A disable and an
    ///   enable of the key before the backend returns do not drop the
    ///   signature. The detection latch does not open again, so a detection
    ///   during the backend call always drops the signature.
    /// - The use boundary is the time when the signer returns the signature. A
    ///   change after the second check is after the sign.
    ///
    /// `duty` is the typed operation. An exit-only enablement stays closed
    /// for every variant except [`SigningDuty::VoluntaryExit`].
    fn ensure_duty_enabled(
        &self,
        pubkey: &PublicKey,
        duty: SigningDuty,
    ) -> Result<(), SignerError> {
        if !doppelganger::signing_allowed(self.enablement.as_ref(), pubkey, duty) {
            let pubkey_hex = hex::encode(pubkey.to_bytes());
            warn!(
                pubkey = %TruncatedPubkey::new(&pubkey_hex),
                "SignerService: signing blocked by doppelganger enablement gate"
            );
            return Err(SignerError::BlockedByDoppelganger);
        }
        if beacon_admission_revoked(duty) {
            warn!("SignerService: beacon node admission revoked");
            return Err(SignerError::BeaconAdmissionRevoked);
        }
        Ok(())
    }

    /// Outer admission check, after an optional test rendezvous.
    async fn admit(&self, pubkey: &PublicKey, duty: SigningDuty) -> Result<(), SignerError> {
        #[cfg(any(test, feature = "test-utils"))]
        if let Some(barrier) = self.admission_barrier() {
            barrier.wait().await;
        }
        #[cfg(not(any(test, feature = "test-utils")))]
        std::future::ready(()).await;
        let result = self.ensure_duty_enabled(pubkey, duty);
        if let Err(err) = &result {
            self.metrics.record_refusal(duty, err);
        }
        result
    }

    /// Typed adapter for a gRPC or Web3Signer key; raw-root
    /// [`Self::sign_backend`] for a local key.
    ///
    /// A typed remote never reaches `sign_backend`, so a backend override
    /// cannot sign for it.
    fn bls_backend_for_duty(
        &self,
        pubkey: &PublicKey,
        signing_root: Root,
        typed: Option<TypedSignFactory>,
    ) -> Arc<dyn Signer> {
        if self.signer.has_typed_remote(&pubkey.to_bytes()) {
            Arc::new(TypedSignAdapter {
                factory: parking_lot::Mutex::new(Some(
                    typed.unwrap_or_else(typed_remote_raw_root_rejected),
                )),
                expected_root: signing_root,
                pubkey: pubkey.clone(),
            })
        } else {
            Arc::clone(&self.sign_backend)
        }
    }

    /// The typed sign of a gRPC or Web3Signer key; `None` for a local key.
    fn typed_remote_factory<F, Fut>(&self, pubkey: &PublicKey, f: F) -> Option<TypedSignFactory>
    where
        F: FnOnce(Arc<dyn TypedSigner + Send + Sync>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<Signature, SigningError>> + Send + 'static,
    {
        let remote = self.signer.get_typed_remote(&pubkey.to_bytes())?;
        Some(Box::new(move || Box::pin(f(remote))))
    }

    /// Map shared-core [`SigningGateError`] into the VC [`SignerError`] surface.
    fn map_gate_error(err: SigningGateError, pubkey_hex: &str) -> SignerError {
        match err {
            SigningGateError::BlockedByDoppelganger => SignerError::BlockedByDoppelganger,
            SigningGateError::BeaconAdmissionRevoked => SignerError::BeaconAdmissionRevoked,
            SigningGateError::SlashingBlocked(e) => SignerError::SlashingBlocked(e),
            SigningGateError::CommitFailed { signing_root, source } => {
                SignerError::CommitFailed { signing_root, source }
            }
            SigningGateError::SigningFailed(msg) => SignerError::SigningFailed(msg),
            SigningGateError::KeyNotFound => SignerError::KeyNotFound(pubkey_hex.to_string()),
            SigningGateError::UnknownPubkey => SignerError::BlockedByDoppelganger,
        }
    }

    /// Decode signature bytes from the shared core into [`Signature`].
    fn signature_from_bytes(bytes: Vec<u8>) -> Result<Signature, SignerError> {
        Signature::from_bytes(&bytes).map_err(|e| {
            SignerError::SigningFailed(format!("invalid signature bytes from sign core: {e}"))
        })
    }

    /// The VC's one slashable sign through [`sign_slashable`]: policy source,
    /// BLS backend, request, `slashing_result` record and error mapping.
    ///
    /// The caller has already admitted the duty and computed its root. This
    /// helper opens no span, so `slashing_result` lands on the caller's
    /// `sign.*` span.
    async fn sign_slashable_vc(
        &self,
        pubkey: &PublicKey,
        gvr: Root,
        req: VcSlashable,
    ) -> Result<Signature, SignerError> {
        // SEC-1: resolve policy under the per-validator lock (and recheck pre-sign).
        let policy = self.timeout_policy_source(pubkey);
        let signer = self.bls_backend_for_duty(pubkey, req.signing_root, req.typed);
        #[cfg(any(test, feature = "test-utils"))]
        let pre_reserve_barrier = self.pre_reserve_barrier();

        let request = SignSlashableRequest {
            locks: &self.validator_locks,
            pubkey,
            enablement: Arc::clone(&self.enablement),
            signer,
            signing_root: req.signing_root,
            sign_timeout: self.sign_timeout,
            policy,
            hooks: Arc::new(req.hooks),
            metrics: Arc::clone(&self.metrics),
            op_name: req.op_name,
            slashing_db: Arc::clone(&self.slashing_db),
            client_cn: AUDIT_CN_VC.to_string(),
            gvr,
            kind: req.kind,
            fork_name: Some(req.fork_name),
            #[cfg(any(test, feature = "test-utils"))]
            pre_reserve_barrier,
        };
        let result = core::sign_slashable_with_store_gate(request, self.store_gate.clone()).await;

        match result {
            Ok(bytes) => {
                observability::logging::record_display(
                    &tracing::Span::current(),
                    "slashing_result",
                    "safe",
                );
                debug!(
                    duration_ms = req.started.elapsed().as_millis() as u64,
                    signing_type = req.signing_type,
                    "Signing completed"
                );
                Self::signature_from_bytes(bytes)
            }
            Err(e) => {
                if matches!(e, SigningGateError::SlashingBlocked(_)) {
                    observability::logging::record_display(
                        &tracing::Span::current(),
                        "slashing_result",
                        "blocked",
                    );
                }
                let err = Self::map_gate_error(e, &req.pubkey_hex);
                self.metrics.record_refusal(req.kind.signing_duty(), &err);
                Err(err)
            }
        }
    }

    // -------------------------------------------------------------------------
    // Non-slashable paths — all route through `sign_nonslashable`
    // -------------------------------------------------------------------------
    //
    // Pattern (mirrors SigningGate):
    //   1. Root derivation in the public wrapper
    //   2. `ensure_duty_enabled` (Result) then `sign_nonslashable_core`
    // No per-validator lock, no slashing-DB staging. VC `debug!`/timing stay here.

    async fn sign_nonslashable_checked(
        &self,
        backend: &dyn Signer,
        pubkey: &PublicKey,
        signing_root: Root,
        duty: SigningDuty,
    ) -> Result<Signature, NonSlashableFailure> {
        let admission = capture_admission();
        let gate =
            self.store_gate.as_ref().map(|store| core::StartGate { store, admission: &admission });
        #[cfg(any(test, feature = "test-utils"))]
        {
            return core::sign_nonslashable_core_paused(
                self.enablement.as_ref(),
                backend,
                pubkey,
                signing_root,
                self.sign_timeout,
                duty,
                gate,
                self.nonslashable_barrier(),
            )
            .await;
        }
        #[cfg(not(any(test, feature = "test-utils")))]
        {
            sign_nonslashable_core(
                self.enablement.as_ref(),
                backend,
                pubkey,
                signing_root,
                self.sign_timeout,
                duty,
                gate,
            )
            .await
        }
    }

    /// Facade wrapper: `ensure_duty_enabled` then [`crate::core::sign_nonslashable_core`].
    ///
    /// VC-specific `debug!` / elapsed timing stay here (operator output, not
    /// core behaviour). `KeyNotFound` and other backend errors fold through
    /// [`SignerError`]'s `From<SigningError>`.
    async fn sign_nonslashable(
        &self,
        pubkey: &PublicKey,
        signing_root: Root,
        duty: SigningDuty,
        op_name: &str,
        backend: Arc<dyn Signer>,
        fork_name: Option<ForkName>,
    ) -> Result<Signature, SignerError> {
        self.sign_nonslashable_reporting(pubkey, signing_root, duty, op_name, backend, fork_name)
            .await
            .0
    }

    /// [`Self::sign_nonslashable`], and `true` when the backend returned a
    /// signature that the sign-start gate then dropped.
    async fn sign_nonslashable_reporting(
        &self,
        pubkey: &PublicKey,
        signing_root: Root,
        duty: SigningDuty,
        op_name: &str,
        backend: Arc<dyn Signer>,
        fork_name: Option<ForkName>,
    ) -> (Result<Signature, SignerError>, bool) {
        // Same gate point as the slashable early check. `op_name` is only the
        // log and metrics label. The exit unlock is `duty`, matched exhaustively
        // inside `signing_allowed`. The admission barrier, when set, parks
        // before that check.
        if let Err(e) = self.admit(pubkey, duty).await {
            return (Err(e), false);
        }

        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let start = Instant::now();

        debug!(
            pubkey = %TruncatedPubkey::new(&pubkey_hex),
            signing_type = op_name,
            "Signing non-slashable duty"
        );

        let outcome =
            self.sign_nonslashable_checked(backend.as_ref(), pubkey, signing_root, duty).await;
        let dropped = matches!(outcome, Err(NonSlashableFailure::Dropped(_)));
        let result = match outcome {
            Ok(sig) => {
                debug!(
                    duration_ms = start.elapsed().as_millis() as u64,
                    signing_type = op_name,
                    "Signing completed"
                );
                Ok(sig)
            }
            Err(NonSlashableFailure::Blocked) => Err(SignerError::BlockedByDoppelganger),
            Err(NonSlashableFailure::Refused(refusal)) => {
                warn!(
                    pubkey = %TruncatedPubkey::new(&pubkey_hex),
                    signing_type = op_name,
                    refusal = %refusal,
                    error = %refusal.error(),
                    "SignerService: the sign-start gate refused the sign before the backend call"
                );
                Err(Self::map_gate_error(refusal.error(), &pubkey_hex))
            }
            Err(NonSlashableFailure::Dropped(refusal)) => {
                warn!(
                    pubkey = %TruncatedPubkey::new(&pubkey_hex),
                    signing_type = op_name,
                    refusal = %refusal,
                    error = %refusal.error(),
                    "SignerService: the signer dropped the signature after the backend returned"
                );
                Err(Self::map_gate_error(refusal.error(), &pubkey_hex))
            }
            Err(NonSlashableFailure::TimedOut { after }) => {
                error!(
                    pubkey = %TruncatedPubkey::new(&pubkey_hex),
                    op = op_name,
                    timeout_secs = after.as_secs_f64(),
                    "SignerService: non-slashable signer timed out"
                );
                Err(SignerError::SigningFailed("signer timed out".to_string()))
            }
            Err(NonSlashableFailure::KeyNotFound) => {
                warn!(
                    pubkey = %TruncatedPubkey::new(&pubkey_hex),
                    signing_type = op_name,
                    "Signing failed"
                );
                Err(SigningError::KeyNotFound(pubkey_hex).into())
            }
            Err(NonSlashableFailure::Backend(e)) => {
                warn!(
                    pubkey = %TruncatedPubkey::new(&pubkey_hex),
                    error = %e,
                    signing_type = op_name,
                    "Signing failed"
                );
                self.metrics.record_signing_error(
                    &e,
                    crate::metrics::sign_type_from_op_name(op_name),
                    crate::metrics::version_label(fork_name),
                );
                Err(e.into())
            }
        };
        if let Err(err) = &result {
            self.metrics.record_refusal(duty, err);
        }
        (result, dropped)
    }

    /// Returns a reference to the underlying composite signer.
    ///
    /// Test-only. Production signing goes through [`ValidatorSigner`], which
    /// consults the doppelganger gate. A raw accessor would skip that gate.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn signer(&self) -> &CompositeSigner {
        &self.signer
    }

    /// Returns a reference to the underlying slashing database.
    pub fn slashing_db(&self) -> &SlashingDb {
        &self.slashing_db
    }

    /// Wait until the slashable per-pubkey lock is free, then drop it.
    /// Returns `false` if `timeout` elapses first.
    ///
    /// Slashable duties (`sign_block`, `sign_attestation`) hold this lock across
    /// the under-lock enablement re-check and the signature. Non-slashable
    /// duties do not take it, so a `true` result does not mean those signatures
    /// have finished. On timeout this wait is dropped; the task that holds the
    /// lock is not cancelled.
    #[must_use = "false means the slashable-lock drain timed out; the holder may still be signing"]
    pub async fn drain_pubkey(&self, pubkey: &[u8; 48], timeout: Duration) -> bool {
        // Acquire-and-drop. Dropping the wait on timeout removes only this waiter.
        match tokio::time::timeout(timeout, self.validator_locks.lock(pubkey)).await {
            Ok(guard) => {
                drop(guard);
                true
            }
            Err(_elapsed) => false,
        }
    }

    /// Hold the per-pubkey signing lock. Test stand-in for an in-flight signature:
    /// drop the guard to let [`Self::drain_pubkey`] proceed. Not a signing API.
    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    pub async fn acquire_signing_lock_for_test(
        &self,
        pubkey: &[u8; 48],
    ) -> tokio::sync::OwnedMutexGuard<()> {
        self.validator_locks.lock(pubkey).await
    }
}

// Single surface: sign methods live only on [`ValidatorSigner`] (RF4-12 / F44).
// No parallel inherent methods and no pure-forward delegation. Callers of a
// concrete [`SignerService`] need `ValidatorSigner` in scope (crate re-exports it).
// Wire conversion via [`Signature::to_bytes`] remains at beacon/gRPC/HTTP boundaries.
//
// `Send` futures — see docs on [`ValidatorSigner`].
#[async_trait]
impl ValidatorSigner for SignerService {
    /// Signs an attestation after checking slashing protection.
    ///
    /// Delegates to [`sign_slashable`] with per-pubkey [`TimeoutPolicy`]:
    /// in-process local keys discard on timeout; remote/unknown retain
    /// (fail-closed). Metrics via [`StandardSlashableHooks::attestation`].
    #[tracing::instrument(name = "sign.attestation", skip_all, fields(slot = data.slot, duty = %Duty::Attestation.as_str(), slashing_result = tracing::field::Empty))]
    async fn sign_attestation(
        &self,
        data: &AttestationData,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        // Entry check: enablement, then admission. Core re-checks both.
        self.admit(pubkey, SigningDuty::Attestation).await?;

        let start = Instant::now();
        let pubkey_hex = hex::encode(pubkey.to_bytes());

        debug!(
            pubkey = %TruncatedPubkey::new(&pubkey_hex),
            slot = data.slot,
            source_epoch = data.source.epoch,
            target_epoch = data.target.epoch,
            signing_type = "attestation",
            "Signing attestation"
        );

        let source_epoch = data.source.epoch;
        let target_epoch = data.target.epoch;

        let ctx = SigningCtx { fork_schedule, genesis_validators_root: *genesis_validators_root };
        let signing_root = signing_root_for(&DutyRef::Attestation(data), &ctx);

        debug!(
            pubkey = %TruncatedPubkey::new(&pubkey_hex),
            signing_root = %TruncatedRoot::new(&signing_root),
            genesis_validators_root = %TruncatedRoot::new(genesis_validators_root),
            slot = data.slot,
            index = data.index,
            source_epoch = data.source.epoch,
            target_epoch = data.target.epoch,
            "Computed attestation signing root"
        );

        // Emit `slashing.check` on the async task so subscribers can observe it
        // before the core moves stage work onto a blocking thread.
        let _slashing_span = tracing::info_span!("slashing.check").entered();
        drop(_slashing_span);

        let gvr = *genesis_validators_root;
        let data_owned = data.clone();
        let sign_ctx = sign_context_at_epoch(pubkey.clone(), fork_schedule, gvr, data.target.epoch);
        let typed = self.typed_remote_factory(pubkey, move |remote| async move {
            remote.sign_attestation(&data_owned, &sign_ctx).await
        });

        let req = VcSlashable {
            started: start,
            pubkey_hex,
            op_name: "sign_attestation",
            signing_type: "attestation",
            hooks: StandardSlashableHooks::attestation(Arc::clone(&self.metrics)),
            kind: SlashableKind::Attestation { source_epoch, target_epoch },
            fork_name: ForkName::from_epoch(data.target.epoch, fork_schedule),
            signing_root,
            typed,
        };
        self.sign_slashable_vc(pubkey, gvr, req).await
    }

    /// Signs a block after checking slashing protection.
    ///
    /// Same shared-core path as [`Self::sign_attestation`] with
    /// [`StandardSlashableHooks::block`] and per-pubkey [`TimeoutPolicy`].
    #[tracing::instrument(name = "sign.block", skip_all, fields(slot = slot, duty = %Duty::Block.as_str(), slashing_result = tracing::field::Empty))]
    async fn sign_block(
        &self,
        block_root: &Root,
        slot: Slot,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        self.admit(pubkey, SigningDuty::Block).await?;

        let start = Instant::now();
        let pubkey_hex = hex::encode(pubkey.to_bytes());

        debug!(
            pubkey = %TruncatedPubkey::new(&pubkey_hex),
            slot = slot,
            signing_type = "block",
            "Signing block"
        );

        let ctx = SigningCtx { fork_schedule, genesis_validators_root: *genesis_validators_root };
        let signing_root = signing_root_for(&DutyRef::BlockRoot { root: block_root, slot }, &ctx);

        let req = VcSlashable {
            started: start,
            pubkey_hex,
            op_name: "sign_block",
            signing_type: "block",
            hooks: StandardSlashableHooks::block(Arc::clone(&self.metrics)),
            kind: SlashableKind::Block { slot },
            fork_name: ForkName::from_epoch(slot / SLOTS_PER_EPOCH, fork_schedule),
            signing_root,
            typed: None,
        };
        self.sign_slashable_vc(pubkey, *genesis_validators_root, req).await
    }

    /// Signs a block from five header leaves after slashing protection.
    ///
    /// Raw-root keys hash the header into [`DutyRef::BlockRoot`] (byte-identical
    /// to [`Self::sign_block`] for the same object root). gRPC and Web3Signer
    /// keys call [`TypedSigner::sign_block_header`] on Gloas or with no body
    /// bytes, else the full or blinded block call.
    #[tracing::instrument(name = "sign.block", skip_all, fields(slot = header.slot, duty = %Duty::Block.as_str(), slashing_result = tracing::field::Empty))]
    async fn sign_block_header(
        &self,
        header: &BeaconBlockHeaderFields,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        self.admit(pubkey, SigningDuty::Block).await?;

        let start = Instant::now();
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let slot = header.slot;

        debug!(
            pubkey = %TruncatedPubkey::new(&pubkey_hex),
            slot = slot,
            signing_type = "block",
            "Signing block header"
        );

        let block_root: Root = header.object_root();
        let ctx = SigningCtx { fork_schedule, genesis_validators_root: *genesis_validators_root };
        let signing_root = signing_root_for(&DutyRef::BlockRoot { root: &block_root, slot }, &ctx);

        let gvr = *genesis_validators_root;
        let header_owned = header.clone();
        let sign_ctx =
            sign_context_at_epoch(pubkey.clone(), fork_schedule, gvr, slot / SLOTS_PER_EPOCH);
        let fork_name = sign_ctx.fork_name;
        // `reserve_then_sign` commits the slashing row before a signer sees the body.
        check_body_layout(header, fork_name)?;
        let typed = self.typed_remote_factory(pubkey, move |remote| async move {
            // Gloas: always SignBlockHeader so Gloas body SSZ never enters a
            // legacy decoder RPC. Pre-Gloas: legacy SSZ RPCs when body bytes
            // remain; header-only callers still use sign_block_header.
            if sign_ctx.fork_name >= ForkName::Gloas || header_owned.body_ssz.is_empty() {
                remote.sign_block_header(&header_owned.spec_header(), &sign_ctx).await
            } else if header_owned.is_blinded {
                let blinded = BlindedBeaconBlock {
                    slot: header_owned.slot,
                    proposer_index: header_owned.proposer_index,
                    parent_root: header_owned.parent_root,
                    state_root: header_owned.state_root,
                    body: header_owned.body_ssz,
                };
                remote.sign_blinded_block(&blinded, &sign_ctx).await
            } else {
                let block = BeaconBlock {
                    slot: header_owned.slot,
                    proposer_index: header_owned.proposer_index,
                    parent_root: header_owned.parent_root,
                    state_root: header_owned.state_root,
                    body: header_owned.body_ssz,
                };
                remote.sign_block(&block, &sign_ctx).await
            }
        });

        let req = VcSlashable {
            started: start,
            pubkey_hex,
            op_name: "sign_block_header",
            signing_type: "block",
            hooks: StandardSlashableHooks::block(Arc::clone(&self.metrics)),
            kind: SlashableKind::Block { slot },
            fork_name,
            signing_root,
            typed,
        };
        self.sign_slashable_vc(pubkey, gvr, req).await
    }

    /// Signs a RANDAO reveal for the given epoch.
    #[tracing::instrument(name = "sign.randao", skip_all, fields(duty = %Duty::Block.as_str()))]
    async fn sign_randao_reveal(
        &self,
        epoch: Epoch,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        let ctx = SigningCtx { fork_schedule, genesis_validators_root: *genesis_validators_root };
        let signing_root = signing_root_for(&DutyRef::Randao(epoch), &ctx);
        let gvr = *genesis_validators_root;
        let epoch_c = epoch;
        let sign_ctx = sign_context_at_epoch(pubkey.clone(), fork_schedule, gvr, epoch);
        let fork_name = sign_ctx.fork_name;
        let typed = self.typed_remote_factory(pubkey, move |remote| async move {
            remote.sign_randao_reveal(epoch_c, &sign_ctx).await
        });
        let backend = self.bls_backend_for_duty(pubkey, signing_root, typed);
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::RandaoReveal,
            "randao",
            backend,
            Some(fork_name),
        )
        .await
    }

    /// Signs a sync committee message for the given beacon block root and slot.
    #[tracing::instrument(name = "sign.sync_committee_message", skip_all, fields(duty = %Duty::SyncCommittee.as_str()))]
    async fn sign_sync_committee_message(
        &self,
        beacon_block_root: &Root,
        slot: Slot,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        let ctx = SigningCtx { fork_schedule, genesis_validators_root: *genesis_validators_root };
        let signing_root =
            signing_root_for(&DutyRef::SyncMessage { beacon_block_root, slot }, &ctx);
        let gvr = *genesis_validators_root;
        let root = *beacon_block_root;
        let sign_ctx =
            sign_context_at_epoch(pubkey.clone(), fork_schedule, gvr, slot / SLOTS_PER_EPOCH);
        let fork_name = sign_ctx.fork_name;
        let typed = self.typed_remote_factory(pubkey, move |remote| async move {
            remote.sign_sync_committee_message(slot, root, &sign_ctx).await
        });
        let backend = self.bls_backend_for_duty(pubkey, signing_root, typed);
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::SyncCommitteeMessage,
            "sync_committee_message",
            backend,
            Some(fork_name),
        )
        .await
    }

    /// Signs payload attestation data with `DOMAIN_PTC_ATTESTER`.
    ///
    /// Non-slashable: routes through `Self::sign_nonslashable`, not
    /// [`sign_slashable`].
    #[tracing::instrument(name = "sign.payload_attestation", skip_all, fields(slot = data.slot))]
    async fn sign_payload_attestation(
        &self,
        data: &PayloadAttestationData,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        let ctx = SigningCtx { fork_schedule, genesis_validators_root: *genesis_validators_root };
        let signing_root = signing_root_for(&DutyRef::PtcAttestation(data), &ctx);
        let gvr = *genesis_validators_root;
        let data_owned = data.clone();
        let sign_ctx =
            sign_context_at_epoch(pubkey.clone(), fork_schedule, gvr, data.slot / SLOTS_PER_EPOCH);
        let fork_name = sign_ctx.fork_name;
        let typed = self.typed_remote_factory(pubkey, move |remote| async move {
            remote.sign_payload_attestation(&data_owned, &sign_ctx).await
        });
        let backend = self.bls_backend_for_duty(pubkey, signing_root, typed);
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::PayloadAttestation,
            "payload_attestation",
            backend,
            Some(fork_name),
        )
        .await
    }

    /// Signs proposer preferences with `DOMAIN_PROPOSER_PREFERENCES`.
    ///
    /// Non-slashable: routes through `Self::sign_nonslashable`, not
    /// [`sign_slashable`].
    #[tracing::instrument(
        name = "sign.proposer_preferences",
        skip_all,
        fields(slot = prefs.proposal_slot)
    )]
    async fn sign_proposer_preferences(
        &self,
        prefs: &ProposerPreferences,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        let ctx = SigningCtx { fork_schedule, genesis_validators_root: *genesis_validators_root };
        let signing_root = signing_root_for(&DutyRef::ProposerPreferences(prefs), &ctx);
        let gvr = *genesis_validators_root;
        let prefs_owned = prefs.clone();
        let sign_ctx = sign_context_at_epoch(
            pubkey.clone(),
            fork_schedule,
            gvr,
            prefs.proposal_slot / SLOTS_PER_EPOCH,
        );
        let fork_name = sign_ctx.fork_name;
        let typed = self.typed_remote_factory(pubkey, move |remote| async move {
            remote.sign_proposer_preferences(&prefs_owned, &sign_ctx).await
        });
        let backend = self.bls_backend_for_duty(pubkey, signing_root, typed);
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::ProposerPreferences,
            "proposer_preferences",
            backend,
            Some(fork_name),
        )
        .await
    }

    /// Signs a builder request auth with `DOMAIN_BUILDER_REQUEST_AUTH`.
    ///
    /// Non-slashable: routes through `Self::sign_nonslashable`, not
    /// [`sign_slashable`]. Genesis fork version + zero GVR (builder-registration
    /// idiom).
    #[tracing::instrument(name = "sign.builder_request_auth", skip_all, fields(slot = auth.slot()))]
    async fn sign_builder_request_auth(
        &self,
        auth: &BuilderRequestAuth,
        pubkey: &PublicKey,
        genesis_fork_version: [u8; 4],
    ) -> Result<Signature, SignerError> {
        let signing_root = signing_root_with_fork_version(
            auth,
            eth_types::DOMAIN_BUILDER_REQUEST_AUTH,
            genesis_fork_version,
            [0u8; 32],
        );
        let auth_owned = auth.clone();
        let fv = genesis_fork_version;
        let sign_ctx = SignContext::new(
            pubkey.clone(),
            ForkInfo {
                previous_version: genesis_fork_version,
                current_version: genesis_fork_version,
                genesis_validators_root: [0u8; 32],
            },
            ForkName::Phase0,
        );
        let typed = self.typed_remote_factory(pubkey, move |remote| async move {
            remote.sign_builder_request_auth(&auth_owned, fv, &sign_ctx).await
        });
        let backend = self.bls_backend_for_duty(pubkey, signing_root, typed);
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::BuilderRequestAuth,
            "builder_request_auth",
            backend,
            Some(ForkName::Phase0),
        )
        .await
    }

    /// Signs a self-build envelope root with `DOMAIN_BEACON_BUILDER`.
    ///
    /// Non-slashable: routes through `Self::sign_nonslashable`, not
    /// [`sign_slashable`]. Per-slot uniqueness is VC-only. A second call for
    /// the same slot is refused. Timeout, remote errors, and a dropped future
    /// keep the reservation (the backend may still complete).
    #[tracing::instrument(name = "sign.execution_payload_envelope", skip_all, fields(slot = slot))]
    async fn sign_execution_payload_envelope_root(
        &self,
        object_root: &Root,
        slot: Slot,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        let ctx = SigningCtx { fork_schedule, genesis_validators_root: *genesis_validators_root };
        let signing_root = signing_root_for(
            &DutyRef::ExecutionPayloadEnvelopeRoot { root: object_root, slot },
            &ctx,
        );
        let gvr = *genesis_validators_root;
        let root = *object_root;
        let sign_ctx =
            sign_context_at_epoch(pubkey.clone(), fork_schedule, gvr, slot / SLOTS_PER_EPOCH);
        let fork_name = sign_ctx.fork_name;
        let typed = self.typed_remote_factory(pubkey, move |remote| async move {
            remote.sign_execution_payload_envelope_root(&root, slot, &sign_ctx).await
        });
        let backend = self.bls_backend_for_duty(pubkey, signing_root, typed);

        let reserved = EnvelopeSlotGuard::reserve(&self.envelope_slots, pubkey.to_bytes(), slot);
        if let Err(err) = &reserved {
            self.metrics.record_refusal(SigningDuty::ExecutionPayloadEnvelope, err);
        }
        let mut guard = reserved?;
        let (result, dropped) = self
            .sign_nonslashable_reporting(
                pubkey,
                signing_root,
                SigningDuty::ExecutionPayloadEnvelope,
                "execution_payload_envelope",
                backend,
                Some(fork_name),
            )
            .await;
        // A signature dropped after the backend returned keeps the slot.
        if let Err(e) = &result {
            if !dropped && envelope_slot_is_unambiguous_no_signature(e) {
                guard.release();
            }
        }
        result
    }

    /// Signs a slot with DOMAIN_SELECTION_PROOF to produce a selection proof.
    #[tracing::instrument(name = "sign.selection_proof", skip_all, fields(duty = %Duty::Aggregate.as_str()))]
    async fn sign_selection_proof(
        &self,
        slot: Slot,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        let ctx = SigningCtx { fork_schedule, genesis_validators_root: *genesis_validators_root };
        let signing_root = signing_root_for(&DutyRef::SelectionProof(slot), &ctx);
        let gvr = *genesis_validators_root;
        let sign_ctx =
            sign_context_at_epoch(pubkey.clone(), fork_schedule, gvr, slot / SLOTS_PER_EPOCH);
        let fork_name = sign_ctx.fork_name;
        let typed = self.typed_remote_factory(pubkey, move |remote| async move {
            remote.sign_selection_proof(slot, &sign_ctx).await
        });
        let backend = self.bls_backend_for_duty(pubkey, signing_root, typed);
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::SelectionProof,
            "selection_proof",
            backend,
            Some(fork_name),
        )
        .await
    }

    /// Signs an AggregateAndProof with DOMAIN_AGGREGATE_AND_PROOF.
    ///
    /// Non-slashable: the inner attestation must already have been committed by
    /// [`Self::sign_attestation`]. This method does not touch the slashing DB.
    ///
    /// Pre-Electra only. From Electra the aggregate is an
    /// [`ElectraAggregateAndProof`], so this method returns
    /// [`SignerError::UnsupportedDuty`] there.
    #[tracing::instrument(name = "sign.aggregate_and_proof", skip_all, fields(duty = %Duty::Aggregate.as_str()))]
    async fn sign_aggregate_and_proof(
        &self,
        aggregate_and_proof: &AggregateAndProof,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        let epoch = aggregate_and_proof.aggregate.data.slot / SLOTS_PER_EPOCH;
        if ForkName::from_epoch(epoch, fork_schedule) >= ForkName::Electra {
            self.metrics.record_rejection(
                crate::metrics::rejection_reason::UNSUPPORTED_TYPE,
                crate::metrics::rejection_sign_type::AGGREGATE_AND_PROOF,
                crate::metrics::version_label(Some(ForkName::from_epoch(epoch, fork_schedule))),
            );
            return Err(SignerError::UnsupportedDuty { duty: "aggregate_and_proof" });
        }
        if let Err(error) = aggregate_and_proof.try_tree_hash_root() {
            return Err(SignerError::SigningFailed(format!(
                "invalid aggregate and proof: {error}"
            )));
        }
        let ctx = SigningCtx { fork_schedule, genesis_validators_root: *genesis_validators_root };
        let signing_root = signing_root_for(&DutyRef::AggregateAndProof(aggregate_and_proof), &ctx);
        let gvr = *genesis_validators_root;
        let agg = aggregate_and_proof.clone();
        let sign_ctx = sign_context_at_epoch(pubkey.clone(), fork_schedule, gvr, epoch);
        let fork_name = sign_ctx.fork_name;
        let typed = self.typed_remote_factory(pubkey, move |remote| async move {
            remote.sign_aggregate_and_proof(&agg, &sign_ctx).await
        });
        let backend = self.bls_backend_for_duty(pubkey, signing_root, typed);
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::AggregateAndProof,
            "aggregate_and_proof",
            backend,
            Some(fork_name),
        )
        .await
    }

    /// Signs a precomputed aggregate-and-proof root with DOMAIN_AGGREGATE_AND_PROOF.
    ///
    /// Non-slashable: same chain-of-custody rule as [`Self::sign_aggregate_and_proof`].
    /// Gloas island HTR; `slot` selects the fork. Does not use `EnvelopeSlotGuard`.
    #[tracing::instrument(name = "sign.aggregate_and_proof_root", skip_all, fields(duty = %Duty::Aggregate.as_str(), slot = slot))]
    async fn sign_aggregate_and_proof_root(
        &self,
        object_root: &Root,
        slot: Slot,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        let ctx = SigningCtx { fork_schedule, genesis_validators_root: *genesis_validators_root };
        let signing_root =
            signing_root_for(&DutyRef::AggregateAndProofRoot { root: object_root, slot }, &ctx);
        let gvr = *genesis_validators_root;
        let root = *object_root;
        let sign_ctx =
            sign_context_at_epoch(pubkey.clone(), fork_schedule, gvr, slot / SLOTS_PER_EPOCH);
        let fork_name = sign_ctx.fork_name;
        let typed = self.typed_remote_factory(pubkey, move |remote| async move {
            remote.sign_aggregate_and_proof_root(&root, slot, &sign_ctx).await
        });
        let backend = self.bls_backend_for_duty(pubkey, signing_root, typed);
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::AggregateAndProofRoot,
            "aggregate_and_proof_root",
            backend,
            Some(fork_name),
        )
        .await
    }

    /// Signs an ElectraAggregateAndProof with DOMAIN_AGGREGATE_AND_PROOF.
    ///
    /// Non-slashable: same chain-of-custody rule as [`Self::sign_aggregate_and_proof`].
    #[tracing::instrument(name = "sign.electra_aggregate_and_proof", skip_all, fields(duty = %Duty::Aggregate.as_str()))]
    async fn sign_electra_aggregate_and_proof(
        &self,
        aggregate_and_proof: &ElectraAggregateAndProof,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        let epoch = aggregate_and_proof.aggregate.data.slot / SLOTS_PER_EPOCH;
        if ForkName::from_epoch(epoch, fork_schedule) >= ForkName::Gloas {
            self.metrics.record_rejection(
                crate::metrics::rejection_reason::UNSUPPORTED_TYPE,
                crate::metrics::rejection_sign_type::AGGREGATE_AND_PROOF,
                crate::metrics::version_label(Some(ForkName::from_epoch(epoch, fork_schedule))),
            );
            return Err(SignerError::UnsupportedDuty { duty: "electra_aggregate_and_proof" });
        }
        if let Err(error) = aggregate_and_proof.try_tree_hash_root() {
            return Err(SignerError::SigningFailed(format!(
                "invalid electra aggregate and proof: {error}"
            )));
        }
        let ctx = SigningCtx { fork_schedule, genesis_validators_root: *genesis_validators_root };
        let signing_root =
            signing_root_for(&DutyRef::ElectraAggregateAndProof(aggregate_and_proof), &ctx);
        let gvr = *genesis_validators_root;
        let agg = aggregate_and_proof.clone();
        let sign_ctx = sign_context_at_epoch(pubkey.clone(), fork_schedule, gvr, epoch);
        let fork_name = sign_ctx.fork_name;
        // gRPC: SignElectraAggregateAndProof. Web3Signer: AGGREGATE_AND_PROOF_V2.
        let typed = self.typed_remote_factory(pubkey, move |remote| async move {
            remote.sign_electra_aggregate_and_proof(&agg, &sign_ctx).await
        });
        let backend = self.bls_backend_for_duty(pubkey, signing_root, typed);
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::ElectraAggregateAndProof,
            "electra_aggregate_and_proof",
            backend,
            Some(fork_name),
        )
        .await
    }

    /// Signs a voluntary exit with DOMAIN_VOLUNTARY_EXIT.
    ///
    /// # Slashing-protection note (C2 invariant)
    ///
    /// Voluntary exits are **not slashable** per the Ethereum consensus spec, so
    /// this function intentionally omits the stage → commit / discard pattern used
    /// by [`Self::sign_attestation`] and [`Self::sign_block`].  There is no
    /// `stage_voluntary_exit` API in the slashing crate.
    ///
    /// The C2 error-handling invariant is still satisfied here: every signer
    /// failure is propagated directly to the caller via `Err` — no error is
    /// swallowed or silently converted to `Ok`.
    #[tracing::instrument(name = "sign.voluntary_exit", skip_all, fields(duty = %Duty::VoluntaryExit.as_str()))]
    async fn sign_voluntary_exit(
        &self,
        voluntary_exit: &VoluntaryExit,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        // EIP-7044 Capella cap is applied inside signing_root_for.
        let ctx = SigningCtx { fork_schedule, genesis_validators_root: *genesis_validators_root };
        let signing_root = signing_root_for(&DutyRef::VoluntaryExit(voluntary_exit), &ctx);
        let gvr = *genesis_validators_root;
        let exit = voluntary_exit.clone();
        let sign_ctx =
            sign_context_for_exit(pubkey.clone(), fork_schedule, gvr, voluntary_exit.epoch);
        let fork_name = sign_ctx.fork_name;
        let typed = self.typed_remote_factory(pubkey, move |remote| async move {
            remote.sign_voluntary_exit(&exit, &sign_ctx).await
        });
        let backend = self.bls_backend_for_duty(pubkey, signing_root, typed);
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::VoluntaryExit,
            "voluntary_exit",
            backend,
            Some(fork_name),
        )
        .await
    }

    /// Signs a builder registration with DOMAIN_APPLICATION_BUILDER.
    ///
    /// No slashing check is needed — builder registrations are not slashable.
    #[tracing::instrument(name = "sign.builder_registration", skip_all, fields(duty = %Duty::ValidatorRegistration.as_str()))]
    async fn sign_builder_registration(
        &self,
        registration: &ValidatorRegistrationV1,
        pubkey: &PublicKey,
        fork_version: [u8; 4],
    ) -> Result<Signature, SignerError> {
        // Per-transport fork version preserved (RF4-10 unifies deliberately).
        // Builder domain uses zero GVR per MEV-Boost / builder-specs.
        let signing_root = signing_root_with_fork_version(
            registration,
            eth_types::DOMAIN_APPLICATION_BUILDER,
            fork_version,
            [0u8; 32],
        );
        let reg = registration.clone();
        let fv = fork_version;
        let sign_ctx = SignContext::new(
            pubkey.clone(),
            ForkInfo {
                previous_version: fork_version,
                current_version: fork_version,
                genesis_validators_root: [0u8; 32],
            },
            ForkName::Phase0,
        );
        let typed = self.typed_remote_factory(pubkey, move |remote| async move {
            remote.sign_builder_registration(&reg, fv, &sign_ctx).await
        });
        let backend = self.bls_backend_for_duty(pubkey, signing_root, typed);
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::BuilderRegistration,
            "builder_registration",
            backend,
            Some(ForkName::Phase0),
        )
        .await
    }

    /// Signs a sync committee selection proof for the given slot and subcommittee.
    #[tracing::instrument(name = "sign.sync_committee_selection_proof", skip_all, fields(duty = %Duty::SyncContribution.as_str()))]
    async fn sign_sync_committee_selection_proof(
        &self,
        slot: Slot,
        subcommittee_index: u64,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        let ctx = SigningCtx { fork_schedule, genesis_validators_root: *genesis_validators_root };
        let signing_root =
            signing_root_for(&DutyRef::SyncSelection { slot, subcommittee_index }, &ctx);
        let gvr = *genesis_validators_root;
        let sign_ctx =
            sign_context_at_epoch(pubkey.clone(), fork_schedule, gvr, slot / SLOTS_PER_EPOCH);
        let fork_name = sign_ctx.fork_name;
        let typed = self.typed_remote_factory(pubkey, move |remote| async move {
            remote.sign_sync_aggregator_selection(slot, subcommittee_index, &sign_ctx).await
        });
        let backend = self.bls_backend_for_duty(pubkey, signing_root, typed);
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::SyncCommitteeSelectionProof,
            "sync_committee_selection_proof",
            backend,
            Some(fork_name),
        )
        .await
    }

    /// Signs a ContributionAndProof with DOMAIN_CONTRIBUTION_AND_PROOF.
    #[tracing::instrument(name = "sign.contribution_and_proof", skip_all, fields(duty = %Duty::SyncContribution.as_str()))]
    async fn sign_contribution_and_proof(
        &self,
        contribution_and_proof: &ContributionAndProof,
        pubkey: &PublicKey,
        fork_schedule: &ForkSchedule,
        genesis_validators_root: &Root,
    ) -> Result<Signature, SignerError> {
        let ctx = SigningCtx { fork_schedule, genesis_validators_root: *genesis_validators_root };
        let signing_root =
            signing_root_for(&DutyRef::ContributionAndProof(contribution_and_proof), &ctx);
        let gvr = *genesis_validators_root;
        let cap = contribution_and_proof.clone();
        let epoch = contribution_and_proof.contribution.slot / SLOTS_PER_EPOCH;
        let sign_ctx = sign_context_at_epoch(pubkey.clone(), fork_schedule, gvr, epoch);
        let fork_name = sign_ctx.fork_name;
        let typed = self.typed_remote_factory(pubkey, move |remote| async move {
            remote.sign_contribution_and_proof(&cap, &sign_ctx).await
        });
        let backend = self.bls_backend_for_duty(pubkey, signing_root, typed);
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::ContributionAndProof,
            "contribution_and_proof",
            backend,
            Some(fork_name),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A captured event: its level, message, the names of the spans in its scope
    /// (to prove a `spawn_blocking`-thread event re-enters the sign span), and the
    /// rendered text of all its non-message fields (to prove no raw secret leaks).
    #[derive(Clone)]
    struct CapturedEvent {
        level: tracing::Level,
        message: String,
        scope: Vec<String>,
        fields_text: String,
    }

    /// A captured span: its name and the `(field, value)` pairs recorded on it —
    /// both at creation (e.g. `slot`/`duty`) and late-bound via `record()` (e.g.
    /// `slashing_result`). Keyed by span id so `on_record` merges onto the same
    /// entry the late value was recorded against.
    #[derive(Clone)]
    struct CapturedSpan {
        name: String,
        fields: Vec<(String, String)>,
    }

    type Events = Arc<parking_lot::Mutex<Vec<CapturedEvent>>>;
    type Spans = Arc<parking_lot::Mutex<std::collections::HashMap<u64, CapturedSpan>>>;

    /// Visits field VALUES (not just names) so span-field landing and redaction
    /// can both be asserted. `%`/`?` values arrive via `record_debug`.
    struct ValueVisitor(Vec<(String, String)>);
    impl tracing::field::Visit for ValueVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push((field.name().to_string(), format!("{value:?}")));
        }
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.push((field.name().to_string(), value.to_string()));
        }
        fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
            self.0.push((field.name().to_string(), value.to_string()));
        }
        fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
            self.0.push((field.name().to_string(), value.to_string()));
        }
    }

    /// Splits an event's `message` from the rendered text of all other fields.
    #[derive(Default)]
    struct EventVisitor {
        message: Option<String>,
        fields_text: String,
    }
    impl tracing::field::Visit for EventVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.message = Some(format!("{value:?}"));
            } else {
                self.fields_text.push_str(&format!("{}={value:?} ", field.name()));
            }
        }
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "message" {
                self.message = Some(value.to_string());
            } else {
                self.fields_text.push_str(&format!("{}={value} ", field.name()));
            }
        }
        fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
            self.fields_text.push_str(&format!("{}={value} ", field.name()));
        }
        fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
            self.fields_text.push_str(&format!("{}={value} ", field.name()));
        }
    }

    /// Test-only capturing layer (format-independent). Non-poisoning
    /// `parking_lot::Mutex` buffers so a failed assertion in one test can never
    /// poison the buffer and cascade into a concurrent test under `cargo test`.
    struct Capture {
        events: Events,
        spans: Spans,
    }

    impl<S> tracing_subscriber::Layer<S> for Capture
    where
        S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    {
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            id: &tracing::span::Id,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut v = ValueVisitor(Vec::new());
            attrs.record(&mut v);
            self.spans.lock().insert(
                id.into_u64(),
                CapturedSpan { name: attrs.metadata().name().to_string(), fields: v.0 },
            );
        }

        fn on_record(
            &self,
            id: &tracing::span::Id,
            values: &tracing::span::Record<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut v = ValueVisitor(Vec::new());
            values.record(&mut v);
            if let Some(span) = self.spans.lock().get_mut(&id.into_u64()) {
                span.fields.extend(v.0);
            }
        }

        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut v = EventVisitor::default();
            event.record(&mut v);
            let scope: Vec<String> = ctx
                .event_scope(event)
                .into_iter()
                .flatten()
                .map(|span| span.name().to_string())
                .collect();
            self.events.lock().push(CapturedEvent {
                level: *event.metadata().level(),
                message: v.message.unwrap_or_default(),
                scope,
                fields_text: v.fields_text,
            });
        }
    }

    /// Issue 2.2 acceptance, in one test (one global subscriber per process):
    /// (1) the `spawn_blocking` closure re-enters the parent sign span so a
    ///     blocking-thread event stays correlated to the duty trace, and
    /// (2) the `sign.block` span actually records `slot` (the bare `fields(slot)`
    ///     form is a silent no-op under `skip_all`; the explicit `slot = slot`
    ///     form is required).
    ///
    /// A global subscriber is required because `spawn_blocking` runs on a
    /// separate OS thread the thread-local dispatcher would not reach. This is
    /// the crate's only `set_global_default` caller, so it always wins the
    /// one-shot install; buffers use a non-poisoning `parking_lot::Mutex` and
    /// every assertion clones out before checking, so a failure stays local even
    /// under `cargo test`'s shared-process, multi-thread model.
    /// Gate 3 (signer): one global subscriber proves, across a representative
    /// sign path, that
    ///  (1) the `spawn_blocking` closure re-enters the parent sign span so a
    ///      blocking-thread event stays correlated to the duty trace,
    ///  (2) the canonical fields land on the span — `slot`/`duty` at creation and
    ///      `slashing_result` late-bound via `record()` (the vanishing-attribute
    ///      guard); the bare `fields(slot)` form is a silent no-op under
    ///      `skip_all`, so the explicit `slot = slot` form is required,
    ///  (3) the validator pubkey appears only truncated — no full pubkey hex
    ///      reaches any event, including the `spawn_blocking`-thread rejection
    ///      line, and
    ///  (4) the per-signature success milestone fires at `debug` while a slashing
    ///      rejection fires at `error`.
    ///
    /// A global subscriber is required because `spawn_blocking` runs on a separate
    /// OS thread the thread-local dispatcher would not reach. This is the crate's
    /// only `set_global_default` caller, so it always wins the one-shot install;
    /// buffers use a non-poisoning `parking_lot::Mutex` and every assertion clones
    /// out before checking, so a failure stays local even under `cargo test`'s
    /// shared-process, multi-thread model.
    #[tokio::test]
    async fn test_sign_path_redaction_level_and_field_conformance() {
        use tracing_subscriber::layer::SubscriberExt;

        let events: Events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let spans: Spans = Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new()));
        let subscriber = tracing_subscriber::registry::Registry::default()
            .with(Capture { events: events.clone(), spans: spans.clone() });
        let _ = tracing::subscriber::set_global_default(subscriber);

        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let full_pubkey_hex = hex::encode(pubkey.to_bytes());
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];

        // Attestation (slot 1000): exercises the first spawn_blocking closure and
        // commits a record at target epoch 101.
        let attestation_data = create_test_attestation_data(100, 101);
        service
            .sign_attestation(&attestation_data, &pubkey, &fork_schedule, &genesis_root)
            .await
            .expect("attestation sign should succeed");

        // Block (slot 3200): exercises the second spawn_blocking closure.
        service
            .sign_block(&[0x11; 32], 3200, &pubkey, &fork_schedule, &genesis_root)
            .await
            .expect("block sign should succeed");

        // Conflicting attestation: same target epoch 101, different data → a
        // double-vote the slashing DB rejects, exercising the blocking-thread
        // `error!` rejection line and `slashing_result = "blocked"`.
        let conflicting = AttestationData {
            slot: 1000,
            index: 5,
            beacon_block_root: [0x99; 32],
            source: Checkpoint { epoch: 100, root: [0x22; 32] },
            target: Checkpoint { epoch: 101, root: [0x44; 32] },
        };
        let blocked =
            service.sign_attestation(&conflicting, &pubkey, &fork_schedule, &genesis_root).await;
        assert!(
            matches!(blocked, Err(SignerError::SlashingBlocked(_))),
            "conflicting attestation must be slashing-blocked, got {blocked:?}"
        );

        let events = events.lock().clone();
        let spans: Vec<CapturedSpan> = spans.lock().values().cloned().collect();

        // (1) Re-entry: the attestation blocking-thread marker carries the span.
        let att_scope = events
            .iter()
            .find(|e| e.message.contains("reserving attestation slashing-protection record"))
            .map(|e| e.scope.clone())
            .expect("attestation blocking-section marker must be captured");
        assert!(
            att_scope.iter().any(|name| name == "sign.attestation"),
            "blocking-section event must inherit the sign.attestation span; scope was {att_scope:?}"
        );

        // (2) Canonical fields land on the span (values, not just names).
        // Match by slot=3200 so concurrent tests that also emit `sign.block`
        // (e.g. SEC-2a enablement tests) cannot pollute the assertion — the
        // global Capture subscriber is process-wide once installed.
        let block = spans
            .iter()
            .find(|s| {
                s.name == "sign.block" && s.fields.iter().any(|(k, v)| k == "slot" && v == "3200")
            })
            .expect("sign.block span with slot=3200 must be created");
        assert!(
            block.fields.iter().any(|(k, v)| k == "duty" && v == "block"),
            "sign.block must record duty=block; fields were {:?}",
            block.fields
        );
        assert!(
            block.fields.iter().any(|(k, v)| k == "slashing_result" && v == "safe"),
            "sign.block must late-bind slashing_result=safe; fields were {:?}",
            block.fields
        );

        let att_spans: Vec<&CapturedSpan> =
            spans.iter().filter(|s| s.name == "sign.attestation").collect();
        assert!(
            att_spans
                .iter()
                .any(|s| s.fields.iter().any(|(k, v)| k == "duty" && v == "attestation")),
            "a sign.attestation span must record duty=attestation"
        );
        // The vanishing-attribute guard: both outcomes land late-bound.
        assert!(
            att_spans
                .iter()
                .any(|s| s.fields.iter().any(|(k, v)| k == "slashing_result" && v == "safe")),
            "a committed attestation must late-bind slashing_result=safe"
        );
        assert!(
            att_spans
                .iter()
                .any(|s| s.fields.iter().any(|(k, v)| k == "slashing_result" && v == "blocked")),
            "the rejected attestation must late-bind slashing_result=blocked"
        );

        // (3) Redaction: the full pubkey hex never appears on ANY event...
        for e in &events {
            assert!(
                !e.fields_text.contains(&full_pubkey_hex) && !e.message.contains(&full_pubkey_hex),
                "full pubkey hex leaked into event {:?} / {}",
                e.message,
                e.fields_text
            );
        }
        // ...and the blocking-thread rejection line carries the truncated pubkey.
        let rejection = events
            .iter()
            .find(|e| e.message.contains("slashing protection rejected duty"))
            .expect("rejection error line must be captured");
        assert!(
            rejection.fields_text.contains("..."),
            "rejection line must render a truncated pubkey; fields were {}",
            rejection.fields_text
        );

        // (4) Level conformance: success at debug, rejection at error.
        let completed = events
            .iter()
            .find(|e| e.message.contains("Signing completed"))
            .expect("success milestone must be captured");
        assert_eq!(
            completed.level,
            tracing::Level::DEBUG,
            "the per-signature success milestone must be debug, not info"
        );
        assert_eq!(rejection.level, tracing::Level::ERROR, "a slashing rejection must be error");
    }
    use crypto::{
        compute_domain, compute_signing_root, signing_root_for, DutyRef, KeyManager, LocalSigner,
        SecretKey, SigningCtx, DOMAIN_BEACON_ATTESTER,
    };
    use eth_types::{
        Checkpoint, SyncAggregatorSelectionData, DOMAIN_CONTRIBUTION_AND_PROOF,
        DOMAIN_SYNC_COMMITTEE, DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF, SLOTS_PER_EPOCH,
    };

    fn create_test_composite_signer_with_key(secret_key: SecretKey) -> Arc<CompositeSigner> {
        let mut manager = KeyManager::new();
        manager.insert(secret_key);
        Arc::new(CompositeSigner::new(LocalSigner::new(manager)))
    }

    fn create_empty_composite_signer() -> Arc<CompositeSigner> {
        Arc::new(CompositeSigner::new(LocalSigner::new(KeyManager::new())))
    }

    fn create_test_attestation_data(source_epoch: u64, target_epoch: u64) -> AttestationData {
        AttestationData {
            slot: 1000,
            index: 5,
            beacon_block_root: [0x11; 32],
            source: Checkpoint { epoch: source_epoch, root: [0x22; 32] },
            target: Checkpoint { epoch: target_epoch, root: [0x33; 32] },
        }
    }

    fn create_test_fork_schedule_for_attestation() -> ForkSchedule {
        ForkSchedule {
            genesis_fork_version: [0x00, 0x00, 0x00, 0x01],
            altair_fork_epoch: 50,
            altair_fork_version: [0x00, 0x00, 0x00, 0x02],
            bellatrix_fork_epoch: u64::MAX,
            bellatrix_fork_version: [0x00, 0x00, 0x00, 0x03],
            capella_fork_epoch: u64::MAX,
            capella_fork_version: [0x00, 0x00, 0x00, 0x04],
            deneb_fork_epoch: u64::MAX,
            deneb_fork_version: [0x00, 0x00, 0x00, 0x05],
            electra_fork_epoch: u64::MAX,
            electra_fork_version: [0x00, 0x00, 0x00, 0x06],
            fulu_fork_epoch: u64::MAX,
            fulu_fork_version: [0x00, 0x00, 0x00, 0x07],
            gloas_fork_epoch: u64::MAX,
            gloas_fork_version: [0x00, 0x00, 0x00, 0x08],
        }
    }

    #[test]
    fn test_signer_service_creation() {
        let signer = create_empty_composite_signer();
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        assert!(service.signer().public_keys().is_empty());
    }

    #[tokio::test]
    async fn test_sign_attestation_success() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db.clone()).with_enablement(always_enabled());

        let attestation_data = create_test_attestation_data(100, 101);
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];

        let result = service
            .sign_attestation(&attestation_data, &pubkey, &fork_schedule, &genesis_root)
            .await;

        assert!(result.is_ok());
        let signature = result.unwrap();

        let fork_name = eth_types::ForkName::from_epoch(101, &fork_schedule);
        let fork_version = fork_name.fork_version(&fork_schedule);
        let domain = compute_domain(DOMAIN_BEACON_ATTESTER, fork_version, genesis_root);
        let signing_root = compute_signing_root(&attestation_data, domain);

        assert!(signature.verify(&pubkey, &signing_root).is_ok());

        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let attestations = slashing_db.get_attestations(&pubkey_hex).expect("failed to get");
        assert_eq!(attestations.len(), 1);
        assert_eq!(attestations[0].source_epoch, 100);
        assert_eq!(attestations[0].target_epoch, 101);
        assert!(attestations[0].signing_root.is_some());
    }

    #[tokio::test]
    async fn test_sign_attestation_success_uses_correct_fork_version() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        // Use a schedule where target_epoch=51 falls in the Phase0 range (before altair at 100)
        let fork_schedule = ForkSchedule {
            genesis_fork_version: [0x00, 0x00, 0x00, 0x01],
            altair_fork_epoch: 100,
            altair_fork_version: [0x00, 0x00, 0x00, 0x02],
            bellatrix_fork_epoch: u64::MAX,
            bellatrix_fork_version: [0x00, 0x00, 0x00, 0x03],
            capella_fork_epoch: u64::MAX,
            capella_fork_version: [0x00, 0x00, 0x00, 0x04],
            deneb_fork_epoch: u64::MAX,
            deneb_fork_version: [0x00, 0x00, 0x00, 0x05],
            electra_fork_epoch: u64::MAX,
            electra_fork_version: [0x00, 0x00, 0x00, 0x06],
            fulu_fork_epoch: u64::MAX,
            fulu_fork_version: [0x00, 0x00, 0x00, 0x07],
            gloas_fork_epoch: u64::MAX,
            gloas_fork_version: [0x00, 0x00, 0x00, 0x08],
        };
        let attestation_data = create_test_attestation_data(50, 51);
        let genesis_root = [0xaa; 32];

        let result = service
            .sign_attestation(&attestation_data, &pubkey, &fork_schedule, &genesis_root)
            .await;

        assert!(result.is_ok());
        let signature = result.unwrap();

        // target_epoch=51 is before altair at 100, so Phase0 fork version is used
        let domain = compute_domain(
            DOMAIN_BEACON_ATTESTER,
            fork_schedule.genesis_fork_version,
            genesis_root,
        );
        let signing_root = compute_signing_root(&attestation_data, domain);

        assert!(signature.verify(&pubkey, &signing_root).is_ok());
    }

    #[tokio::test]
    async fn test_sign_attestation_prevents_double_vote_after_signing() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let attestation_data1 = create_test_attestation_data(100, 101);
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];

        let result1 = service
            .sign_attestation(&attestation_data1, &pubkey, &fork_schedule, &genesis_root)
            .await;
        assert!(result1.is_ok());

        let attestation_data2 = create_test_attestation_data(99, 101);
        let result2 = service
            .sign_attestation(&attestation_data2, &pubkey, &fork_schedule, &genesis_root)
            .await;

        assert!(result2.is_err());
        match result2.unwrap_err() {
            SignerError::SlashingBlocked(_) => {}
            _ => panic!("expected SlashingBlocked error"),
        }
    }

    #[tokio::test]
    async fn test_sign_attestation_allows_multiple_non_conflicting() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db.clone()).with_enablement(always_enabled());

        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];

        let attestation_data1 = create_test_attestation_data(100, 101);
        let result1 = service
            .sign_attestation(&attestation_data1, &pubkey, &fork_schedule, &genesis_root)
            .await;
        assert!(result1.is_ok());

        let attestation_data2 = create_test_attestation_data(101, 102);
        let result2 = service
            .sign_attestation(&attestation_data2, &pubkey, &fork_schedule, &genesis_root)
            .await;
        assert!(result2.is_ok());

        let attestation_data3 = create_test_attestation_data(102, 103);
        let result3 = service
            .sign_attestation(&attestation_data3, &pubkey, &fork_schedule, &genesis_root)
            .await;
        assert!(result3.is_ok());

        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let attestations = slashing_db.get_attestations(&pubkey_hex).expect("failed to get");
        assert_eq!(attestations.len(), 3);
    }

    #[tokio::test]
    async fn test_sign_attestation_key_not_found() {
        let signer = create_empty_composite_signer();
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let attestation_data = create_test_attestation_data(100, 101);
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];

        let result = service
            .sign_attestation(&attestation_data, &pubkey, &fork_schedule, &genesis_root)
            .await;

        assert!(result.is_err());
        match result.unwrap_err() {
            SignerError::KeyNotFound(pk) => {
                assert_eq!(pk, hex::encode(pubkey.to_bytes()));
            }
            _ => panic!("expected KeyNotFound error"),
        }
    }

    #[tokio::test]
    async fn test_sign_attestation_slashing_blocked_double_vote() {
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let pubkey_hex = hex::encode(pubkey.to_bytes());

        let gvr = [0xaau8; 32]; // test gvr matching genesis_root below
        slashing_db
            .seed_attestation(&pubkey_hex, 100, 101, None, &gvr)
            .expect("record should succeed");

        let signer = create_empty_composite_signer();
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let attestation_data = create_test_attestation_data(99, 101);
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];

        let result = service
            .sign_attestation(&attestation_data, &pubkey, &fork_schedule, &genesis_root)
            .await;

        assert!(result.is_err());
        match result.unwrap_err() {
            SignerError::SlashingBlocked(_) => {}
            _ => panic!("expected SlashingBlocked error"),
        }
    }

    #[tokio::test]
    async fn test_sign_attestation_different_validators_isolated() {
        let secret_key1 = SecretKey::generate();
        let secret_key2 = SecretKey::generate();
        let pubkey1 = secret_key1.public_key();
        let pubkey2 = secret_key2.public_key();

        let signer = create_empty_composite_signer();
        signer.add_local_key(secret_key1);
        signer.add_local_key(secret_key2);

        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let attestation_data = create_test_attestation_data(100, 101);
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];

        let result1 = service
            .sign_attestation(&attestation_data, &pubkey1, &fork_schedule, &genesis_root)
            .await;
        assert!(result1.is_ok());

        let result2 = service
            .sign_attestation(&attestation_data, &pubkey2, &fork_schedule, &genesis_root)
            .await;
        assert!(result2.is_ok());
    }

    #[test]
    fn test_signer_error_display() {
        let err = SignerError::KeyNotFound("abc123".to_string());
        assert_eq!(err.to_string(), "key not found for pubkey: abc123");

        use slashing::AttestationSlashingViolation;
        let slashing_err =
            SlashingError::SlashableAttestation(AttestationSlashingViolation::DoubleVote {
                target_epoch: 100,
            });
        let err = SignerError::SlashingBlocked(slashing_err);
        assert!(err.to_string().contains("signing blocked by slashing protection"));

        let err = SignerError::SigningFailed("remote error".to_string());
        assert!(err.to_string().contains("signing failed"));

        let err = SignerError::UnsupportedDuty { duty: "payload_attestation" };
        assert_eq!(err.to_string(), "unsupported duty: payload_attestation");
    }

    /// W4-S4b: the one rule behind the entry, under-lock and after-reserve
    /// admission checks. A duty without the admission requirement is never
    /// refused.
    #[test]
    fn admission_revoked_by_table() {
        let generation = Arc::new(std::sync::atomic::AtomicU64::new(3));
        let scoped = CapturedAdmission::Scoped(BeaconAdmission::new(3, Arc::clone(&generation)));
        let revokes = CapturedAdmission::Missing { revokes: true };
        let open = CapturedAdmission::Missing { revokes: false };
        let check = |case: &str, captured: &CapturedAdmission, duty: SigningDuty, want: bool| {
            assert_eq!(admission_revoked_by(captured, duty), want, "{case} ({duty:?})");
        };
        check("scoped, holding", &scoped, SigningDuty::Block, false);
        check("missing, revokes", &revokes, SigningDuty::Attestation, true);
        check("missing, open", &open, SigningDuty::Block, false);
        check("missing revokes, no admission duty", &revokes, SigningDuty::VoluntaryExit, false);
        generation.fetch_add(1, std::sync::atomic::Ordering::Release);
        check("scoped, moved", &scoped, SigningDuty::Attestation, true);
        check("scoped moved, no admission duty", &scoped, SigningDuty::VoluntaryExit, false);
    }

    /// 751-6: the missing-scope rule for both builds. `(false, _)` is the
    /// production arm. A test build of this crate has `test-utils`, so its
    /// `cfg` branch is the other one; the `const` assert above evaluates the
    /// production arm in each build without `test-utils`.
    #[test]
    fn missing_scope_revokes_table() {
        let cases = [
            ("production, no opt-in", false, false, true),
            ("production, opt-in flag ignored", false, true, true),
            ("test-utils fixture, no opt-in", true, false, false),
            ("test-utils, opted in", true, true, true),
        ];
        for (case, test_utils, opted_in, revokes) in cases {
            assert_eq!(missing_scope_revokes(test_utils, opted_in), revokes, "{case}");
        }
    }

    /// A duty that requires beacon admission is refused when no task-local
    /// admission scope is installed. Voluntary exit does not require that
    /// scope. The keymanager may still read the validator index from a beacon
    /// node. That read is not the fence.
    #[tokio::test]
    async fn signing_without_an_admission_scope_is_refused() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];
        let attestation_data = create_test_attestation_data(100, 101);
        let err = require_beacon_admission_scope(service.sign_attestation(
            &attestation_data,
            &pubkey,
            &fork_schedule,
            &genesis_root,
        ))
        .await
        .expect_err("missing admission scope");
        assert!(
            matches!(err, SignerError::BeaconAdmissionRevoked),
            "missing scope must fail closed, got {err:?}"
        );
        let exit = eth_types::VoluntaryExit { epoch: 5, validator_index: 1 };
        require_beacon_admission_scope(service.sign_voluntary_exit(
            &exit,
            &pubkey,
            &fork_schedule,
            &genesis_root,
        ))
        .await
        .expect("voluntary exit does not require beacon admission");
        let holding = BeaconAdmission::unbound();
        with_beacon_admission(
            holding,
            service.sign_attestation(&attestation_data, &pubkey, &fork_schedule, &genesis_root),
        )
        .await
        .expect("a holding scope allows the attestation");
    }

    /// Every `SigningDuty` variant once, in [`duty_ordinal`] order.
    const ALL_SIGNING_DUTIES: [SigningDuty; 16] = [
        SigningDuty::Attestation,
        SigningDuty::Block,
        SigningDuty::RandaoReveal,
        SigningDuty::SyncCommitteeMessage,
        SigningDuty::SelectionProof,
        SigningDuty::AggregateAndProof,
        SigningDuty::ElectraAggregateAndProof,
        SigningDuty::AggregateAndProofRoot,
        SigningDuty::SyncCommitteeSelectionProof,
        SigningDuty::ContributionAndProof,
        SigningDuty::PayloadAttestation,
        SigningDuty::ProposerPreferences,
        SigningDuty::BuilderRegistration,
        SigningDuty::BuilderRequestAuth,
        SigningDuty::ExecutionPayloadEnvelope,
        SigningDuty::VoluntaryExit,
    ];

    /// No wildcard: a new `SigningDuty` variant does not compile until it has
    /// an ordinal here and a call in [`call_signing_duty`].
    /// [`all_signing_duties_lists_every_variant_of_the_source`] fails until it
    /// is in [`ALL_SIGNING_DUTIES`] too.
    fn duty_ordinal(duty: SigningDuty) -> usize {
        match duty {
            SigningDuty::Attestation => 0,
            SigningDuty::Block => 1,
            SigningDuty::RandaoReveal => 2,
            SigningDuty::SyncCommitteeMessage => 3,
            SigningDuty::SelectionProof => 4,
            SigningDuty::AggregateAndProof => 5,
            SigningDuty::ElectraAggregateAndProof => 6,
            SigningDuty::AggregateAndProofRoot => 7,
            SigningDuty::SyncCommitteeSelectionProof => 8,
            SigningDuty::ContributionAndProof => 9,
            SigningDuty::PayloadAttestation => 10,
            SigningDuty::ProposerPreferences => 11,
            SigningDuty::BuilderRegistration => 12,
            SigningDuty::BuilderRequestAuth => 13,
            SigningDuty::ExecutionPayloadEnvelope => 14,
            SigningDuty::VoluntaryExit => 15,
        }
    }

    struct DutyFixture {
        service: SignerService,
        pubkey: PublicKey,
        schedule: ForkSchedule,
    }

    /// The admission state that [`call_signing_duty`] runs each call under.
    enum DutyScope {
        /// No admission scope, with the missing-scope rule opted in.
        Missing,
        /// A scope whose generation moved before the call.
        Moved(BeaconAdmission),
    }

    impl DutyScope {
        fn moved() -> Self {
            let generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let admission = BeaconAdmission::new(0, Arc::clone(&generation));
            generation.fetch_add(1, std::sync::atomic::Ordering::Release);
            Self::Moved(admission)
        }
    }

    /// Run `fut` under `scope`. The asserts make the scope state a checked
    /// precondition, not a comment.
    async fn under<T>(
        scope: &DutyScope,
        fut: impl std::future::Future<Output = Result<T, SignerError>>,
    ) -> Result<(), SignerError> {
        match scope {
            DutyScope::Missing => {
                assert!(
                    BEACON_ADMISSION.try_with(|_| ()).is_err(),
                    "the missing-scope case must run with no admission scope"
                );
                require_beacon_admission_scope(fut).await.map(drop)
            }
            DutyScope::Moved(admission) => {
                assert!(!admission.holds(), "the moved-scope case must run under a moved scope");
                with_beacon_admission(admission.clone(), fut).await.map(drop)
            }
        }
    }

    /// How many `SignerService` methods [`call_signing_duty`] calls for `duty`.
    fn methods_per_duty(duty: SigningDuty) -> usize {
        if duty == SigningDuty::Block {
            2
        } else {
            1
        }
    }

    impl DutyFixture {
        fn new() -> Self {
            let secret_key = SecretKey::generate();
            let pubkey = secret_key.public_key();
            let signer = create_test_composite_signer_with_key(secret_key);
            let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
            let service =
                SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());
            Self { service, pubkey, schedule: create_test_fork_schedule() }
        }
    }

    /// Every `SignerService` method that signs `duty`, each run under
    /// `scope` (see [`under`]). `Block` has two (`sign_block`,
    /// `sign_block_header`); see [`methods_per_duty`].
    async fn call_signing_duty(
        fx: &DutyFixture,
        duty: SigningDuty,
        scope: &DutyScope,
    ) -> Vec<(&'static str, Result<(), SignerError>)> {
        let DutyFixture { service, pubkey, schedule } = fx;
        let genesis_root = [0xaa; 32];
        let root = [0x11; 32];
        let electra_slot = schedule.electra_fork_epoch * SLOTS_PER_EPOCH;
        match duty {
            SigningDuty::Attestation => {
                let attestation = create_test_attestation_data(1, 2);
                vec![(
                    "sign_attestation",
                    under(
                        scope,
                        service.sign_attestation(&attestation, pubkey, schedule, &genesis_root),
                    )
                    .await,
                )]
            }
            SigningDuty::Block => {
                let header = BeaconBlockHeaderFields {
                    slot: 1,
                    proposer_index: 1,
                    parent_root: root,
                    state_root: root,
                    body_root: root,
                    body_ssz: Vec::new(),
                    is_blinded: false,
                };
                vec![
                    (
                        "sign_block",
                        under(scope, service.sign_block(&root, 1, pubkey, schedule, &genesis_root))
                            .await,
                    ),
                    (
                        "sign_block_header",
                        under(
                            scope,
                            service.sign_block_header(&header, pubkey, schedule, &genesis_root),
                        )
                        .await,
                    ),
                ]
            }
            SigningDuty::RandaoReveal => vec![(
                "sign_randao_reveal",
                under(scope, service.sign_randao_reveal(1, pubkey, schedule, &genesis_root)).await,
            )],
            SigningDuty::SyncCommitteeMessage => vec![(
                "sign_sync_committee_message",
                under(
                    scope,
                    service.sign_sync_committee_message(&root, 1, pubkey, schedule, &genesis_root),
                )
                .await,
            )],
            SigningDuty::SelectionProof => vec![(
                "sign_selection_proof",
                under(scope, service.sign_selection_proof(1, pubkey, schedule, &genesis_root))
                    .await,
            )],
            SigningDuty::AggregateAndProof => {
                let aggregate = create_test_aggregate_and_proof(100);
                vec![(
                    "sign_aggregate_and_proof",
                    under(
                        scope,
                        service.sign_aggregate_and_proof(
                            &aggregate,
                            pubkey,
                            schedule,
                            &genesis_root,
                        ),
                    )
                    .await,
                )]
            }
            SigningDuty::ElectraAggregateAndProof => {
                let electra = create_test_electra_aggregate_and_proof(electra_slot);
                vec![(
                    "sign_electra_aggregate_and_proof",
                    under(
                        scope,
                        service.sign_electra_aggregate_and_proof(
                            &electra,
                            pubkey,
                            schedule,
                            &genesis_root,
                        ),
                    )
                    .await,
                )]
            }
            SigningDuty::AggregateAndProofRoot => vec![(
                "sign_aggregate_and_proof_root",
                under(
                    scope,
                    service.sign_aggregate_and_proof_root(
                        &root,
                        electra_slot,
                        pubkey,
                        schedule,
                        &genesis_root,
                    ),
                )
                .await,
            )],
            SigningDuty::SyncCommitteeSelectionProof => vec![(
                "sign_sync_committee_selection_proof",
                under(
                    scope,
                    service.sign_sync_committee_selection_proof(
                        1,
                        0,
                        pubkey,
                        schedule,
                        &genesis_root,
                    ),
                )
                .await,
            )],
            SigningDuty::ContributionAndProof => {
                let contribution = eth_types::ContributionAndProof {
                    aggregator_index: 1,
                    contribution: eth_types::SyncCommitteeContribution {
                        slot: 1,
                        beacon_block_root: root,
                        subcommittee_index: 0,
                        aggregation_bits: vec![0xff],
                        signature: vec![0xaa; 96],
                    },
                    selection_proof: vec![0xbb; 96],
                };
                vec![(
                    "sign_contribution_and_proof",
                    under(
                        scope,
                        service.sign_contribution_and_proof(
                            &contribution,
                            pubkey,
                            schedule,
                            &genesis_root,
                        ),
                    )
                    .await,
                )]
            }
            SigningDuty::PayloadAttestation => {
                let payload = eth_types::PayloadAttestationData {
                    beacon_block_root: root,
                    slot: 1,
                    payload_present: true,
                    blob_data_available: false,
                };
                vec![(
                    "sign_payload_attestation",
                    under(
                        scope,
                        service.sign_payload_attestation(&payload, pubkey, schedule, &genesis_root),
                    )
                    .await,
                )]
            }
            SigningDuty::ProposerPreferences => {
                let prefs = eth_types::ProposerPreferences {
                    dependent_root: root,
                    proposal_slot: 1,
                    validator_index: 1,
                    fee_recipient: [0x22; 20],
                    target_gas_limit: 30_000_000,
                };
                vec![(
                    "sign_proposer_preferences",
                    under(
                        scope,
                        service.sign_proposer_preferences(&prefs, pubkey, schedule, &genesis_root),
                    )
                    .await,
                )]
            }
            SigningDuty::BuilderRegistration => {
                let registration = eth_types::ValidatorRegistrationV1 {
                    fee_recipient: [0x22; 20],
                    gas_limit: 30_000_000,
                    timestamp: 1,
                    pubkey: pubkey.to_bytes(),
                };
                vec![(
                    "sign_builder_registration",
                    under(
                        scope,
                        service.sign_builder_registration(
                            &registration,
                            pubkey,
                            schedule.genesis_fork_version,
                        ),
                    )
                    .await,
                )]
            }
            SigningDuty::BuilderRequestAuth => {
                let auth =
                    eth_types::BuilderRequestAuth::new(b"https://builder.example".to_vec(), 1)
                        .expect("auth");
                vec![(
                    "sign_builder_request_auth",
                    under(
                        scope,
                        service.sign_builder_request_auth(
                            &auth,
                            pubkey,
                            schedule.genesis_fork_version,
                        ),
                    )
                    .await,
                )]
            }
            SigningDuty::ExecutionPayloadEnvelope => vec![(
                "sign_execution_payload_envelope_root",
                under(
                    scope,
                    service.sign_execution_payload_envelope_root(
                        &root,
                        1,
                        pubkey,
                        schedule,
                        &genesis_root,
                    ),
                )
                .await,
            )],
            SigningDuty::VoluntaryExit => {
                let exit = eth_types::VoluntaryExit { epoch: 5, validator_index: 1 };
                vec![(
                    "sign_voluntary_exit",
                    under(
                        scope,
                        service.sign_voluntary_exit(&exit, pubkey, schedule, &genesis_root),
                    )
                    .await,
                )]
            }
        }
    }

    /// The unit variant names of `doppelganger::SigningDuty`, read from its
    /// source. A line that is not a comment, an attribute or `Name,` fails,
    /// so the reader cannot skip a variant.
    fn signing_duty_variants_in_source() -> Vec<String> {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../doppelganger/src/enablement.rs");
        let source = std::fs::read_to_string(path).expect("read the SigningDuty source");
        let (_, rest) = source.split_once("pub enum SigningDuty {").expect("SigningDuty enum");
        let (body, _) = rest.split_once("\n}").expect("end of the SigningDuty enum");
        body.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("//") && !line.starts_with("#["))
            .map(|line| {
                let name = line.strip_suffix(',').unwrap_or(line);
                assert!(
                    name.starts_with(|c: char| c.is_ascii_uppercase())
                        && name.chars().all(|c| c.is_ascii_alphanumeric()),
                    "not a unit variant line: {line:?}"
                );
                name.to_owned()
            })
            .collect()
    }

    /// RSA N11 (#949): [`ALL_SIGNING_DUTIES`] has every variant of the enum
    /// source exactly once, in [`duty_ordinal`] order.
    #[test]
    fn all_signing_duties_lists_every_variant_of_the_source() {
        let source = signing_duty_variants_in_source();
        let table: Vec<String> = ALL_SIGNING_DUTIES.iter().map(|d| format!("{d:?}")).collect();
        assert_eq!(table, source, "ALL_SIGNING_DUTIES must match the SigningDuty source");
        let ordinals: Vec<usize> = ALL_SIGNING_DUTIES.into_iter().map(duty_ordinal).collect();
        assert_eq!(ordinals, (0..source.len()).collect::<Vec<_>>(), "duty_ordinal order");
    }

    /// Every admission duty is refused at the service entry under `scope`:
    /// [`methods_per_duty`] calls, each `BeaconAdmissionRevoked`, and one
    /// entry WARN per call, so a later re-check is not the one that refused.
    /// Voluntary exit signs with no WARN.
    async fn assert_every_duty_refused_at_entry(scope: DutyScope) {
        let fx = DutyFixture::new();
        for duty in ALL_SIGNING_DUTIES {
            let (calls, warns) = with_warns(call_signing_duty(&fx, duty, &scope)).await;
            let lines: Vec<String> =
                warns.iter().map(|w| format!("{} {}", w.message, w.fields_text)).collect();
            assert_eq!(calls.len(), methods_per_duty(duty), "{duty:?}: calls made");
            if duty == SigningDuty::VoluntaryExit {
                for (method, result) in &calls {
                    assert!(result.is_ok(), "{method}: an exit needs no admission, got {result:?}");
                }
                assert!(warns.is_empty(), "{duty:?}: no WARN, got {lines:?}");
                continue;
            }
            for (method, result) in &calls {
                assert!(
                    matches!(result, Err(SignerError::BeaconAdmissionRevoked)),
                    "{method} ({duty:?}): the admission must fail closed, got {result:?}"
                );
            }
            assert_eq!(
                warns.len(),
                calls.len(),
                "{duty:?}: one entry WARN per call, got {lines:?}"
            );
            assert!(
                warns.iter().all(|w| {
                    w.message == "SignerService: beacon node admission revoked"
                        && w.fields_text.is_empty()
                }),
                "{duty:?}: refused at the service entry, got {lines:?}"
            );
        }
    }

    /// 751-6: every `SigningDuty` variant runs through the exhaustive
    /// [`call_signing_duty`] with no scope and the missing-scope rule opted
    /// in. `ElectraAggregateAndProof` and `AggregateAndProofRoot` have no
    /// `SigningGate` method, so this is their only missing-scope test.
    #[tokio::test]
    async fn every_signing_duty_variant_has_a_missing_scope_case() {
        assert_every_duty_refused_at_entry(DutyScope::Missing).await;
    }

    /// RSA N6 (#949): the same, under a scope whose generation moved. This is
    /// the only moved-scope test of `ElectraAggregateAndProof` and
    /// `AggregateAndProofRoot`.
    #[tokio::test]
    async fn every_signing_duty_variant_refuses_a_moved_admission() {
        assert_every_duty_refused_at_entry(DutyScope::moved()).await;
    }

    /// RF4-03 (M1): production `sign_block` commit arm returns `CommitFailed`
    /// with the real signing root — not a hand-built enum.
    #[tokio::test]
    async fn test_sign_block_commit_failure_is_commit_failed_not_slashing_blocked() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service = SignerService::for_test(signer, Arc::clone(&slashing_db))
            .with_enablement(always_enabled());

        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];
        let block_root = [0x11; 32];
        let slot = 5u64;

        let epoch = slot / SLOTS_PER_EPOCH;
        let fork_name = eth_types::ForkName::from_epoch(epoch, &schedule);
        let fork_version = fork_name.fork_version(&schedule);
        let expected_root = compute_signing_root(
            &block_root,
            compute_domain(eth_types::DOMAIN_BEACON_PROPOSER, fork_version, genesis_root),
        );

        slashing_db.fail_next_commits(1);
        let err = service
            .sign_block(&block_root, slot, &pubkey, &schedule, &genesis_root)
            .await
            .expect_err("injected commit failure must surface");

        match &err {
            SignerError::CommitFailed { signing_root, source } => {
                assert_eq!(*signing_root, expected_root, "must carry the production signing root");
                assert!(
                    source.to_string().contains("injected commit failure"),
                    "source should be the inject: {source}"
                );
            }
            SignerError::SlashingBlocked(_) => {
                panic!("commit failure must NOT be reported as SlashingBlocked")
            }
            other => panic!("expected CommitFailed from production path, got: {other:?}"),
        }
        assert!(err.permits_retry_with_root(&expected_root));
        assert!(!err.permits_retry_with_root(&[0xff; 32]));

        // Nothing written; same-root retry after inject is exhausted succeeds.
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        assert!(
            slashing_db.get_blocks(&pubkey_hex).expect("query").is_empty(),
            "failed commit must leave no row"
        );
        service
            .sign_block(&block_root, slot, &pubkey, &schedule, &genesis_root)
            .await
            .expect("same-root retry after CommitFailed must succeed");
        assert_eq!(slashing_db.get_blocks(&pubkey_hex).expect("query").len(), 1);
    }

    /// RF4-03 (M1): production `sign_attestation` commit arm returns `CommitFailed`.
    #[tokio::test]
    async fn test_sign_attestation_commit_failure_is_commit_failed_not_slashing_blocked() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service = SignerService::for_test(signer, Arc::clone(&slashing_db))
            .with_enablement(always_enabled());

        let attestation_data = create_test_attestation_data(100, 101);
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];

        let epoch = attestation_data.target.epoch;
        let fork_name = eth_types::ForkName::from_epoch(epoch, &fork_schedule);
        let fork_version = fork_name.fork_version(&fork_schedule);
        let expected_root = compute_signing_root(
            &attestation_data,
            compute_domain(DOMAIN_BEACON_ATTESTER, fork_version, genesis_root),
        );

        slashing_db.fail_next_commits(1);
        let err = service
            .sign_attestation(&attestation_data, &pubkey, &fork_schedule, &genesis_root)
            .await
            .expect_err("injected commit failure must surface");

        match &err {
            SignerError::CommitFailed { signing_root, .. } => {
                assert_eq!(*signing_root, expected_root);
            }
            SignerError::SlashingBlocked(_) => {
                panic!("commit failure must NOT be reported as SlashingBlocked")
            }
            other => panic!("expected CommitFailed from production path, got: {other:?}"),
        }
        assert!(err.permits_retry_with_root(&expected_root));
        assert!(!err.permits_retry_with_root(&[0xee; 32]));

        let pubkey_hex = hex::encode(pubkey.to_bytes());
        assert!(slashing_db.get_attestations(&pubkey_hex).expect("query").is_empty());
        service
            .sign_attestation(&attestation_data, &pubkey, &fork_schedule, &genesis_root)
            .await
            .expect("same-root retry after CommitFailed must succeed");
    }

    /// RF4-03: stage rejection maps to `SlashingBlocked` (never retry different root).
    #[tokio::test]
    async fn test_slashing_rejection_maps_to_slashing_blocked() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];

        service
            .sign_block(&[0x11; 32], 5, &pubkey, &schedule, &genesis_root)
            .await
            .expect("first proposal ok");

        let blocked = service
            .sign_block(&[0x22; 32], 5, &pubkey, &schedule, &genesis_root)
            .await
            .expect_err("double proposal must fail");
        match &blocked {
            SignerError::SlashingBlocked(_) => {}
            other => panic!("stage rejection must be SlashingBlocked, got: {other:?}"),
        }
        // Retry semantics on the first blocked error (not a second call).
        assert!(!blocked.permits_retry_with_root(&[0x11; 32]), "SlashingBlocked must refuse retry");
        assert!(!blocked.permits_retry_with_root(&[0x22; 32]));
    }

    /// RF4-03: pure unit check that `CommitFailed` retry helper is root-equality only.
    #[test]
    fn test_commit_failed_carries_signing_root_for_same_root_retry() {
        let signing_root = [0xcd; 32];
        let other_root = [0xef; 32];
        let err = SignerError::CommitFailed {
            signing_root,
            source: SlashingError::MigrationFailed("io".into()),
        };

        assert!(
            err.permits_retry_with_root(&signing_root),
            "same-root retry must be permitted after CommitFailed"
        );
        assert!(
            !err.permits_retry_with_root(&other_root),
            "different-root retry must be refused after CommitFailed"
        );

        match err {
            SignerError::CommitFailed { signing_root: r, .. } => assert_eq!(r, signing_root),
            other => panic!("expected CommitFailed, got {other:?}"),
        }
    }

    /// RF4-03: gate and service taxonomies agree on the two slashing concepts
    /// and their retry contracts (table-driven over both enums).
    #[test]
    fn test_gate_and_service_error_taxonomies_agree() {
        use slashing::{AttestationSlashingViolation, BlockSlashingViolation};

        let root_a = [0x11; 32];
        let root_b = [0x22; 32];

        let cases: &[(
            &str,
            SignerError,
            SigningGateError,
            /* same-root ok */ bool,
            /* other-root ok */ bool,
        )] = &[
            (
                "slashing_blocked_attestation",
                SignerError::SlashingBlocked(SlashingError::SlashableAttestation(
                    AttestationSlashingViolation::DoubleVote { target_epoch: 1 },
                )),
                SigningGateError::SlashingBlocked(SlashingError::SlashableAttestation(
                    AttestationSlashingViolation::DoubleVote { target_epoch: 1 },
                )),
                false,
                false,
            ),
            (
                "slashing_blocked_block",
                SignerError::SlashingBlocked(SlashingError::SlashableBlock(
                    BlockSlashingViolation::DoubleBlockProposal { slot: 9 },
                )),
                SigningGateError::SlashingBlocked(SlashingError::SlashableBlock(
                    BlockSlashingViolation::DoubleBlockProposal { slot: 9 },
                )),
                false,
                false,
            ),
            (
                "commit_failed",
                SignerError::CommitFailed {
                    signing_root: root_a,
                    source: SlashingError::MigrationFailed("io".into()),
                },
                SigningGateError::CommitFailed {
                    signing_root: root_a,
                    source: SlashingError::MigrationFailed("io".into()),
                },
                true,
                false,
            ),
            (
                "beacon_admission_revoked",
                SignerError::BeaconAdmissionRevoked,
                SigningGateError::BeaconAdmissionRevoked,
                false,
                false,
            ),
            (
                "blocked_by_doppelganger",
                SignerError::BlockedByDoppelganger,
                SigningGateError::BlockedByDoppelganger,
                false,
                false,
            ),
        ];

        for (name, service_err, gate_err, same_ok, other_ok) in cases {
            assert_eq!(
                service_err.permits_retry_with_root(&root_a),
                *same_ok,
                "{name}: service same-root"
            );
            assert_eq!(
                service_err.permits_retry_with_root(&root_b),
                *other_ok,
                "{name}: service other-root"
            );
            assert_eq!(
                gate_err.permits_retry_with_root(&root_a),
                *same_ok,
                "{name}: gate same-root"
            );
            assert_eq!(
                gate_err.permits_retry_with_root(&root_b),
                *other_ok,
                "{name}: gate other-root"
            );

            // Both sides expose the same concept via discriminant-level matches.
            match (service_err, gate_err) {
                (SignerError::SlashingBlocked(_), SigningGateError::SlashingBlocked(_))
                | (SignerError::BeaconAdmissionRevoked, SigningGateError::BeaconAdmissionRevoked)
                | (SignerError::BlockedByDoppelganger, SigningGateError::BlockedByDoppelganger) => {
                }
                (
                    SignerError::CommitFailed { signing_root: s, .. },
                    SigningGateError::CommitFailed { signing_root: g, .. },
                ) => {
                    assert_eq!(s, g, "{name}: carried roots must match");
                }
                other => panic!("{name}: taxonomy mismatch: {other:?}"),
            }
        }
    }

    #[test]
    fn test_truncate_error_body_short_message() {
        let msg = "short error";
        let result = truncate_error_body(msg, 200);
        assert_eq!(result, "short error");
    }

    #[test]
    fn test_truncate_error_body_exact_limit() {
        let msg = "a".repeat(200);
        let result = truncate_error_body(&msg, 200);
        assert_eq!(result, msg);
    }

    #[test]
    fn test_truncate_error_body_over_limit() {
        let msg = "a".repeat(300);
        let result = truncate_error_body(&msg, 200);
        assert_eq!(result.len(), 200 + "... (truncated)".len());
        assert!(result.ends_with("... (truncated)"));
        assert!(result.starts_with(&"a".repeat(200)));
    }

    #[test]
    fn test_remote_signer_error_truncated_on_conversion() {
        let long_msg = "x".repeat(500);
        let signing_error = SigningError::RemoteSignerError(long_msg);
        let signer_error: SignerError = signing_error.into();
        match signer_error {
            SignerError::SigningFailed(msg) => {
                assert!(msg.len() < 500);
                assert!(msg.ends_with("... (truncated)"));
            }
            _ => panic!("expected SigningFailed"),
        }
    }

    #[test]
    fn test_signer_service_accessors() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let keys = service.signer().public_keys();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0], pubkey.to_bytes());
    }

    // --- Block signing tests ---

    fn create_test_fork_schedule() -> ForkSchedule {
        ForkSchedule {
            genesis_fork_version: [0, 0, 0, 0],
            altair_fork_epoch: 10,
            altair_fork_version: [1, 0, 0, 0],
            bellatrix_fork_epoch: 20,
            bellatrix_fork_version: [2, 0, 0, 0],
            capella_fork_epoch: 30,
            capella_fork_version: [3, 0, 0, 0],
            deneb_fork_epoch: 40,
            deneb_fork_version: [4, 0, 0, 0],
            electra_fork_epoch: 50,
            electra_fork_version: [5, 0, 0, 0],
            fulu_fork_epoch: 60,
            fulu_fork_version: [6, 0, 0, 0],
            gloas_fork_epoch: u64::MAX,
            gloas_fork_version: [7, 0, 0, 0],
        }
    }

    #[tokio::test]
    async fn test_sign_block_safe_proposal() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db.clone()).with_enablement(always_enabled());

        let block_root = [0x11; 32];
        let slot = 5;
        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];

        let result = service.sign_block(&block_root, slot, &pubkey, &schedule, &genesis_root).await;
        assert!(result.is_ok());

        let signature = result.unwrap();

        let fork_version = schedule.genesis_fork_version;
        let domain = compute_domain(eth_types::DOMAIN_BEACON_PROPOSER, fork_version, genesis_root);
        let signing_root = compute_signing_root(&block_root, domain);
        assert!(signature.verify(&pubkey, &signing_root).is_ok());

        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let blocks = slashing_db.get_blocks(&pubkey_hex).expect("failed to get");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].slot, 5);
        assert!(blocks[0].signing_root.is_some());
    }

    #[tokio::test]
    async fn test_sign_block_header_matches_sign_block_at_fulu() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let db_header = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let db_block = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let header_svc = SignerService::for_test(Arc::clone(&signer), db_header)
            .with_enablement(always_enabled());
        let block_svc = SignerService::for_test(signer, db_block).with_enablement(always_enabled());

        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];
        let slot = 60 * SLOTS_PER_EPOCH;
        let header = BeaconBlockHeaderFields {
            slot,
            proposer_index: 7,
            parent_root: [0x11; 32],
            state_root: [0x22; 32],
            body_root: [0x33; 32],
            body_ssz: Vec::new(),
            is_blinded: false,
        };
        let block_root = header.object_root();

        let sig_header = header_svc
            .sign_block_header(&header, &pubkey, &schedule, &genesis_root)
            .await
            .expect("header sign");
        let sig_block = block_svc
            .sign_block(&block_root, slot, &pubkey, &schedule, &genesis_root)
            .await
            .expect("root sign");
        assert_eq!(sig_header.to_bytes(), sig_block.to_bytes());
    }

    /// The second block conflicts with the first, so `SlashingBlocked` would show
    /// that slashing protection saw the body of the wrong fork.
    #[tokio::test]
    async fn sign_block_header_refuses_a_body_of_another_fork_before_slashing_protection() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service =
            SignerService::for_test(signer, Arc::clone(&db)).with_enablement(always_enabled());
        let schedule = create_test_fork_schedule();
        let gvr = [0xaa; 32];

        let deneb = eth_types::external_vector_deneb_body().as_ssz_bytes();
        let electra = eth_types::external_vector_electra_body().as_ssz_bytes();
        let blinded_deneb = eth_types::external_vector_blinded_deneb_body().as_ssz_bytes();
        let blinded_electra = eth_types::external_vector_blinded_electra_body().as_ssz_bytes();
        let deneb_slot = 40 * SLOTS_PER_EPOCH;
        let electra_slot = 50 * SLOTS_PER_EPOCH;
        for (slot, is_blinded, body, other_body) in [
            (deneb_slot, false, &deneb, &electra),
            (deneb_slot + 1, true, &blinded_deneb, &blinded_electra),
            (electra_slot, false, &electra, &deneb),
            (electra_slot + 1, true, &blinded_electra, &blinded_deneb),
        ] {
            let header = |body: &Vec<u8>, body_root| BeaconBlockHeaderFields {
                slot,
                proposer_index: 7,
                parent_root: [0x11; 32],
                state_root: [0x22; 32],
                body_root,
                body_ssz: body.clone(),
                is_blinded,
            };
            let good = header(body, [0x33; 32]);
            let signed = service.sign_block_header(&good, &pubkey, &schedule, &gvr).await;
            assert!(signed.is_ok(), "slot {slot}: {signed:?}");

            let wrong = header(other_body, [0x44; 32]);
            let err = service
                .sign_block_header(&wrong, &pubkey, &schedule, &gvr)
                .await
                .expect_err("body of another fork");
            assert!(matches!(err, SignerError::SigningFailed(_)), "slot {slot}: {err:?}");
        }
        let rows = db.get_blocks(&hex::encode(pubkey.to_bytes())).expect("blocks");
        assert_eq!(rows.len(), 4, "only the four valid blocks: {rows:?}");
    }

    #[tokio::test]
    async fn test_sign_block_double_proposal_rejected() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];

        let result1 = service.sign_block(&[0x11; 32], 5, &pubkey, &schedule, &genesis_root).await;
        assert!(result1.is_ok());

        let result2 = service.sign_block(&[0x22; 32], 5, &pubkey, &schedule, &genesis_root).await;
        assert!(result2.is_err());
        match result2.unwrap_err() {
            SignerError::SlashingBlocked(_) => {}
            other => panic!("expected SlashingBlocked, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_sign_block_key_not_found() {
        let signer = create_empty_composite_signer();
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];

        let result = service.sign_block(&[0x11; 32], 5, &pubkey, &schedule, &genesis_root).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            SignerError::KeyNotFound(_) => {}
            other => panic!("expected KeyNotFound, got: {other:?}"),
        }
    }

    // --- RANDAO signing tests ---

    #[tokio::test]
    async fn test_sign_randao_reveal() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];
        let epoch = 5_u64;

        let result = service.sign_randao_reveal(epoch, &pubkey, &schedule, &genesis_root).await;
        assert!(result.is_ok());

        let signature = result.unwrap();

        let domain =
            compute_domain(eth_types::DOMAIN_RANDAO, schedule.genesis_fork_version, genesis_root);
        let signing_root = compute_signing_root(&epoch, domain);
        assert!(signature.verify(&pubkey, &signing_root).is_ok());
    }

    /// The real signer refuses when a generation attached after the primary moves.
    ///
    /// A mock that returns false from its own hook does not exercise
    /// [`SignerService::ensure_duty_enabled`].
    #[tokio::test]
    async fn signer_refuses_randao_when_the_second_generation_moves() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());
        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];
        let primary = Arc::new(AtomicU64::new(0));
        let second = Arc::new(AtomicU64::new(4));
        let admission =
            BeaconAdmission::new(0, Arc::clone(&primary)).and_generation(4, Arc::clone(&second));
        second.fetch_add(1, Ordering::Release);

        let err = with_beacon_admission(
            admission,
            service.sign_randao_reveal(5, &pubkey, &schedule, &genesis_root),
        )
        .await
        .expect_err("the second generation must refuse the real signer");
        assert!(matches!(err, SignerError::BeaconAdmissionRevoked), "{err:?}");
    }

    /// Run `fut` under a thread-local [`Capture`] and return its WARN events.
    ///
    /// The default `#[tokio::test]` runtime is current-thread and the service
    /// entry check runs on the caller's task, so the capture sees its WARN.
    async fn with_warns<T>(fut: impl std::future::Future<Output = T>) -> (T, Vec<CapturedEvent>) {
        use tracing_subscriber::layer::SubscriberExt;

        let events = Events::default();
        let subscriber = tracing_subscriber::registry::Registry::default()
            .with(Capture { events: Arc::clone(&events), spans: Spans::default() });
        let guard = tracing::subscriber::set_default(subscriber);
        let out = fut.await;
        drop(guard);
        let warns =
            events.lock().iter().filter(|e| e.level == tracing::Level::WARN).cloned().collect();
        (out, warns)
    }

    /// Exactly one WARN, the service entry refusal, with `message` and
    /// `fields` verbatim and without the full pubkey hex.
    fn assert_one_service_entry_warn(
        warns: &[CapturedEvent],
        message: &str,
        fields: &str,
        pubkey_hex: &str,
    ) {
        let lines: Vec<String> =
            warns.iter().map(|w| format!("{} {}", w.message, w.fields_text)).collect();
        assert_eq!(warns.len(), 1, "one service entry WARN, got {lines:?}");
        assert_eq!(warns[0].message, message, "entry WARN text");
        assert_eq!(warns[0].fields_text, fields, "entry WARN fields");
        assert!(!lines[0].contains(pubkey_hex), "full pubkey in the entry WARN: {}", lines[0]);
    }

    /// W4-S4c (750-9, #736): a detected key reports `BlockedByDoppelganger`
    /// at the service entry even when its admission also moved, writes no
    /// row, and logs only the doppelganger WARN, with the pubkey truncated.
    #[tokio::test]
    async fn doppelganger_block_wins_over_revoked_admission() {
        use std::sync::atomic::{AtomicU64, Ordering};

        struct Detected;
        impl SigningEnablement for Detected {
            fn is_signing_enabled(&self, _pubkey: &PublicKey) -> bool {
                false
            }

            fn voluntary_exit_only(&self) -> bool {
                false
            }

            fn blocked_by_doppelganger(&self, _pubkey: &PublicKey) -> bool {
                true
            }
        }

        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service = SignerService::for_test(signer, Arc::clone(&slashing_db))
            .with_enablement(Arc::new(Detected));
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let attestation = create_test_attestation_data(3, 4);
        let generation = Arc::new(AtomicU64::new(0));
        let admission = BeaconAdmission::new(0, Arc::clone(&generation));
        generation.fetch_add(1, Ordering::Release);

        let (result, warns) = with_warns(with_beacon_admission(
            admission,
            service.sign_attestation(&attestation, &pubkey, &fork_schedule, &[0xaa; 32]),
        ))
        .await;
        let err = result.expect_err("a detected key must not sign");

        assert!(matches!(err, SignerError::BlockedByDoppelganger), "{err:?}");
        let rows = slashing_db.get_attestations(&pubkey_hex).expect("attestation rows");
        assert!(rows.is_empty(), "the entry refusal must not write a row: {rows:?}");
        let truncated = TruncatedPubkey::new(&pubkey_hex).to_string();
        assert_one_service_entry_warn(
            &warns,
            "SignerService: signing blocked by doppelganger enablement gate",
            &format!("pubkey={truncated} "),
            &pubkey_hex,
        );
    }

    /// With enablement open, a moved admission is refused at the service
    /// entry with only the admission WARN, which logs no pubkey.
    #[tokio::test]
    async fn revoked_admission_with_open_enablement_warns_once_at_service_entry() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service = SignerService::for_test(signer, Arc::clone(&slashing_db))
            .with_enablement(always_enabled());
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let attestation = create_test_attestation_data(3, 4);
        let generation = Arc::new(AtomicU64::new(0));
        let admission = BeaconAdmission::new(0, Arc::clone(&generation));
        generation.fetch_add(1, Ordering::Release);

        let (result, warns) = with_warns(with_beacon_admission(
            admission,
            service.sign_attestation(&attestation, &pubkey, &fork_schedule, &[0xaa; 32]),
        ))
        .await;
        let err = result.expect_err("a moved admission must not sign");

        assert!(matches!(err, SignerError::BeaconAdmissionRevoked), "{err:?}");
        let rows = slashing_db.get_attestations(&pubkey_hex).expect("attestation rows");
        assert!(rows.is_empty(), "the entry refusal must not write a row: {rows:?}");
        assert_one_service_entry_warn(
            &warns,
            "SignerService: beacon node admission revoked",
            "",
            &pubkey_hex,
        );
    }

    /// #946 (Harper N4, mutant S9b): an exit-only enablement refuses a
    /// slashable and a non-slashable duty at the service entry, with only the
    /// entry WARN. The entry reads the enablement for the real duty.
    #[tokio::test]
    async fn exit_only_enablement_refuses_other_duties_at_service_entry() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let truncated = TruncatedPubkey::new(&pubkey_hex).to_string();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service = SignerService::for_test(signer, Arc::clone(&slashing_db))
            .with_enablement(Arc::new(OfflineExitEnablement::new(&pubkey)));
        let attestation_schedule = create_test_fork_schedule_for_attestation();
        let schedule = create_test_fork_schedule();
        let attestation = create_test_attestation_data(3, 4);

        let (attested, attestation_warns) = with_warns(service.sign_attestation(
            &attestation,
            &pubkey,
            &attestation_schedule,
            &[0xaa; 32],
        ))
        .await;
        let (revealed, randao_warns) =
            with_warns(service.sign_randao_reveal(5, &pubkey, &schedule, &[0xaa; 32])).await;

        for (duty, result, warns) in [
            ("attestation", attested.map(drop), attestation_warns),
            ("randao reveal", revealed.map(drop), randao_warns),
        ] {
            assert!(
                matches!(result, Err(SignerError::BlockedByDoppelganger)),
                "{duty}: expected BlockedByDoppelganger, got {result:?}"
            );
            assert_one_service_entry_warn(
                &warns,
                "SignerService: signing blocked by doppelganger enablement gate",
                &format!("pubkey={truncated} "),
                &pubkey_hex,
            );
        }
        let rows = slashing_db.get_attestations(&pubkey_hex).expect("attestation rows");
        assert!(rows.is_empty(), "the entry refusal must not write a row: {rows:?}");
    }

    /// Always enabled; sends on `entered` from its first `is_signing_enabled`
    /// call, which is the entry check (admission is read just after it).
    struct EnteredOnce {
        inner: Arc<dyn SigningEnablement>,
        entered: parking_lot::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    }

    impl SigningEnablement for EnteredOnce {
        fn is_signing_enabled(&self, pubkey: &PublicKey) -> bool {
            if let Some(entered) = self.entered.lock().take() {
                let _ = entered.send(());
            }
            self.inner.is_signing_enabled(pubkey)
        }

        fn voluntary_exit_only(&self) -> bool {
            self.inner.voluntary_exit_only()
        }

        fn blocked_by_doppelganger(&self, pubkey: &PublicKey) -> bool {
            self.inner.blocked_by_doppelganger(pubkey)
        }
    }

    /// W4-S4a (766-2): the entry check passes, the sign waits for a held
    /// per-validator lock, and the generation moves during that wait. The sign
    /// is refused under the lock, before any reserve: no block row and no
    /// signature.
    ///
    /// Current-thread: the sign task runs from its entry check to the lock
    /// wait without yielding, so the test resumes only once it is parked.
    #[tokio::test(flavor = "current_thread")]
    async fn signer_service_refuses_block_header_after_lock_wait_when_admission_moves() {
        use std::sync::atomic::{AtomicU64, Ordering};

        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let pubkey_bytes = pubkey.to_bytes();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let enablement = EnteredOnce {
            inner: always_enabled(),
            entered: parking_lot::Mutex::new(Some(entered_tx)),
        };
        let service = Arc::new(
            SignerService::for_test(signer, Arc::clone(&slashing_db))
                .with_enablement(Arc::new(enablement)),
        );
        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];
        let header = BeaconBlockHeaderFields {
            slot: 64,
            proposer_index: 1,
            parent_root: [0x11; 32],
            state_root: [0x12; 32],
            body_root: [0x13; 32],
            body_ssz: Vec::new(),
            is_blinded: false,
        };
        let generation = Arc::new(AtomicU64::new(0));
        let lock_handles = || Arc::strong_count(&service.validator_locks.get(&pubkey_bytes));

        let held = service.acquire_signing_lock_for_test(&pubkey_bytes).await;
        let before = lock_handles();
        let sign = tokio::spawn(with_beacon_admission(
            BeaconAdmission::new(0, Arc::clone(&generation)),
            {
                let service = Arc::clone(&service);
                let pubkey = pubkey.clone();
                async move {
                    service.sign_block_header(&header, &pubkey, &schedule, &genesis_root).await
                }
            },
        ));
        tokio::time::timeout(Duration::from_secs(30), entered_rx)
            .await
            .expect("hang guard: the entry check must run")
            .expect("the entry check must run");
        assert_eq!(lock_handles(), before + 1, "the sign must be parked on the held lock");
        generation.fetch_add(1, Ordering::Release);
        // A reserve attempted after this point fails as `CommitFailed`.
        slashing_db.fail_next_commits(1);
        drop(held);

        let result = tokio::time::timeout(Duration::from_secs(30), sign)
            .await
            .expect("hang guard")
            .expect("join");
        let rows = slashing_db.get_blocks(&hex::encode(pubkey_bytes)).expect("rows");
        assert!(rows.is_empty(), "no block row may be written: {rows:?}");
        assert!(
            matches!(result, Err(SignerError::BeaconAdmissionRevoked)),
            "expected BeaconAdmissionRevoked before any reserve, got {result:?}"
        );
    }

    #[tokio::test]
    async fn test_sign_randao_reveal_key_not_found() {
        let signer = create_empty_composite_signer();
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];

        let result = service.sign_randao_reveal(5, &pubkey, &schedule, &genesis_root).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            SignerError::KeyNotFound(_) => {}
            other => panic!("expected KeyNotFound, got: {other:?}"),
        }
    }

    fn gloas_ptc_fixture() -> PayloadAttestationData {
        PayloadAttestationData {
            beacon_block_root: [0x11; 32],
            slot: 1,
            payload_present: true,
            blob_data_available: false,
        }
    }

    fn gloas_ptc_fork_schedule() -> ForkSchedule {
        let mut schedule = create_test_fork_schedule();
        schedule.gloas_fork_epoch = 0;
        schedule.gloas_fork_version = [0x07, 0x00, 0x00, 0x01];
        schedule
    }

    /// Signing a payload attestation writes no slashing-DB row (row count
    /// before and after).
    #[tokio::test]
    async fn test_sign_payload_attestation_writes_no_slashing_row() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service = SignerService::for_test(signer, Arc::clone(&slashing_db))
            .with_enablement(always_enabled());

        let before_blocks = slashing_db.get_blocks(&pubkey_hex).expect("query blocks").len();
        let before_attestations =
            slashing_db.get_attestations(&pubkey_hex).expect("query attestations").len();

        let schedule = gloas_ptc_fork_schedule();
        let gvr = [0u8; 32];
        let data = gloas_ptc_fixture();
        let sig = service
            .sign_payload_attestation(&data, &pubkey, &schedule, &gvr)
            .await
            .expect("payload attestation is non-slashable and must sign");

        let kat_root: Root =
            hex::decode(rvc_spec_vectors::spec_kat::KAT_GLOAS_PAYLOAD_ATTESTATION_SIGNING_ROOT)
                .expect("kat hex")
                .try_into()
                .expect("32-byte kat root");
        assert!(
            sig.verify(&pubkey, &kat_root).is_ok(),
            "payload attestation must verify over KAT_GLOAS_PAYLOAD_ATTESTATION_SIGNING_ROOT, not a fallback domain"
        );

        let after_blocks = slashing_db.get_blocks(&pubkey_hex).expect("query blocks").len();
        let after_attestations =
            slashing_db.get_attestations(&pubkey_hex).expect("query attestations").len();
        assert_eq!(after_blocks, before_blocks, "payload attestation must not write a block row");
        assert_eq!(
            after_attestations, before_attestations,
            "payload attestation must not write an attestation row"
        );
    }

    fn gloas_prefs_fixture() -> ProposerPreferences {
        ProposerPreferences {
            dependent_root: [0x33; 32],
            proposal_slot: 32,
            validator_index: 3,
            fee_recipient: [0x44; 20],
            target_gas_limit: 36_000_000,
        }
    }

    /// Signing proposer preferences writes no slashing-DB row (row count
    /// before and after).
    #[tokio::test]
    async fn test_sign_proposer_preferences_writes_no_slashing_row() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service = SignerService::for_test(signer, Arc::clone(&slashing_db))
            .with_enablement(always_enabled());

        let before_blocks = slashing_db.get_blocks(&pubkey_hex).expect("query blocks").len();
        let before_attestations =
            slashing_db.get_attestations(&pubkey_hex).expect("query attestations").len();

        let schedule = gloas_ptc_fork_schedule();
        let gvr = [0u8; 32];
        let prefs = gloas_prefs_fixture();
        let sig = service
            .sign_proposer_preferences(&prefs, &pubkey, &schedule, &gvr)
            .await
            .expect("proposer preferences is non-slashable and must sign");

        let kat_root: Root =
            hex::decode(rvc_spec_vectors::spec_kat::KAT_GLOAS_PROPOSER_PREFERENCES_SIGNING_ROOT)
                .expect("kat hex")
                .try_into()
                .expect("32-byte kat root");
        assert!(
            sig.verify(&pubkey, &kat_root).is_ok(),
            "proposer preferences must verify over KAT_GLOAS_PROPOSER_PREFERENCES_SIGNING_ROOT, not a fallback domain"
        );

        let after_blocks = slashing_db.get_blocks(&pubkey_hex).expect("query blocks").len();
        let after_attestations =
            slashing_db.get_attestations(&pubkey_hex).expect("query attestations").len();
        assert_eq!(after_blocks, before_blocks, "proposer preferences must not write a block row");
        assert_eq!(
            after_attestations, before_attestations,
            "proposer preferences must not write an attestation row"
        );
    }

    fn kat_builder_request_auth() -> BuilderRequestAuth {
        BuilderRequestAuth::new(hex::decode("1234567890abcdef").unwrap(), 1).unwrap()
    }

    /// Signing builder request auth writes no slashing-DB row.
    #[tokio::test]
    async fn test_sign_builder_request_auth_writes_no_slashing_row() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service = SignerService::for_test(signer, Arc::clone(&slashing_db))
            .with_enablement(always_enabled());

        let before_blocks = slashing_db.get_blocks(&pubkey_hex).expect("query blocks").len();
        let before_attestations =
            slashing_db.get_attestations(&pubkey_hex).expect("query attestations").len();

        let auth = kat_builder_request_auth();
        let sig = service
            .sign_builder_request_auth(&auth, &pubkey, [0; 4])
            .await
            .expect("builder request auth is non-slashable and must sign");

        let kat_root: Root = hex::decode(
            rvc_spec_vectors::builder_request_auth_kat::KAT_GLOAS_BUILDER_REQUEST_AUTH_SIGNING_ROOT,
        )
        .expect("kat hex")
        .try_into()
        .expect("32-byte kat root");
        assert!(
            sig.verify(&pubkey, &kat_root).is_ok(),
            "builder request auth must verify over KAT_GLOAS_BUILDER_REQUEST_AUTH_SIGNING_ROOT"
        );

        let after_blocks = slashing_db.get_blocks(&pubkey_hex).expect("query blocks").len();
        let after_attestations =
            slashing_db.get_attestations(&pubkey_hex).expect("query attestations").len();
        assert_eq!(after_blocks, before_blocks, "builder request auth must not write a block row");
        assert_eq!(
            after_attestations, before_attestations,
            "builder request auth must not write an attestation row"
        );
    }

    fn envelope_object_root() -> Root {
        hex::decode("98f593cc36356b342abda8c5d87daa12afb5ea0595eeeb7393bf04d39acc381a")
            .expect("spec envelope object root hex")
            .try_into()
            .expect("32-byte object root")
    }

    /// Signing a self-build envelope writes no slashing-DB row; a second
    /// call for the same slot is refused (still no row).
    #[tokio::test]
    async fn test_sign_execution_payload_envelope_root_single_flight_no_slashing_row() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service = SignerService::for_test(signer, Arc::clone(&slashing_db))
            .with_enablement(always_enabled());

        let before_blocks = slashing_db.get_blocks(&pubkey_hex).expect("query blocks").len();
        let before_attestations =
            slashing_db.get_attestations(&pubkey_hex).expect("query attestations").len();

        let schedule = gloas_ptc_fork_schedule();
        let gvr = [0u8; 32];
        let object_root = envelope_object_root();
        let slot = 1;
        let sig = service
            .sign_execution_payload_envelope_root(&object_root, slot, &pubkey, &schedule, &gvr)
            .await
            .expect("envelope is non-slashable and must sign");

        let kat_root: Root = hex::decode(
            rvc_spec_vectors::gloas_signing_kat::KAT_GLOAS_EXECUTION_PAYLOAD_ENVELOPE_SIGNING_ROOT,
        )
        .expect("kat hex")
        .try_into()
        .expect("32-byte kat root");
        assert!(
            sig.verify(&pubkey, &kat_root).is_ok(),
            "envelope must verify over KAT_GLOAS_EXECUTION_PAYLOAD_ENVELOPE_SIGNING_ROOT"
        );

        let after_first_blocks = slashing_db.get_blocks(&pubkey_hex).expect("query blocks").len();
        let after_first_attestations =
            slashing_db.get_attestations(&pubkey_hex).expect("query attestations").len();
        assert_eq!(after_first_blocks, before_blocks, "envelope must not write a block row");
        assert_eq!(
            after_first_attestations, before_attestations,
            "envelope must not write an attestation row"
        );

        let other_root = [0x22u8; 32];
        let second = service
            .sign_execution_payload_envelope_root(&other_root, slot, &pubkey, &schedule, &gvr)
            .await;
        match second {
            Err(SignerError::EnvelopeSlotAlreadySigned { slot: s }) => assert_eq!(s, slot),
            other => panic!("second envelope for the same slot must be refused, got: {other:?}"),
        }

        let after_blocks = slashing_db.get_blocks(&pubkey_hex).expect("query blocks").len();
        let after_attestations =
            slashing_db.get_attestations(&pubkey_hex).expect("query attestations").len();
        assert_eq!(after_blocks, before_blocks, "refused envelope must not write a block row");
        assert_eq!(
            after_attestations, before_attestations,
            "refused envelope must not write an attestation row"
        );

        let other_slot = slot + 1;
        service
            .sign_execution_payload_envelope_root(&other_root, other_slot, &pubkey, &schedule, &gvr)
            .await
            .expect("a different slot must still be signable");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_envelope_timeout_retains_slot() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let mut km = KeyManager::new();
        km.insert(secret_key);
        let slow: Arc<dyn Signer> =
            Arc::new(SlowSigner { inner: LocalSigner::new(km), sleep: Duration::from_millis(400) });
        let composite = create_empty_composite_signer();
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(composite, slashing_db)
            .with_enablement(always_enabled())
            .with_sign_timeout(Duration::from_millis(50))
            .with_sign_backend(slow);

        let schedule = gloas_ptc_fork_schedule();
        let gvr = [0u8; 32];
        let slot = 1;
        let first = service
            .sign_execution_payload_envelope_root(
                &envelope_object_root(),
                slot,
                &pubkey,
                &schedule,
                &gvr,
            )
            .await;
        assert!(
            matches!(
                first,
                Err(SignerError::SigningFailed(ref msg)) if msg.contains("timed out")
            ),
            "expected timeout, got: {first:?}"
        );

        let second = service
            .sign_execution_payload_envelope_root(&[0x22u8; 32], slot, &pubkey, &schedule, &gvr)
            .await;
        match second {
            Err(SignerError::EnvelopeSlotAlreadySigned { slot: s }) => assert_eq!(s, slot),
            other => panic!("timeout must retain the slot, got: {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_envelope_dropped_future_retains_slot() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let mut km = KeyManager::new();
        km.insert(secret_key);
        let slow: Arc<dyn Signer> =
            Arc::new(SlowSigner { inner: LocalSigner::new(km), sleep: Duration::from_secs(5) });
        let composite = create_empty_composite_signer();
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = Arc::new(
            SignerService::for_test(composite, slashing_db)
                .with_enablement(always_enabled())
                .with_sign_timeout(Duration::from_secs(30))
                .with_sign_backend(slow),
        );

        let schedule = gloas_ptc_fork_schedule();
        let gvr = [0u8; 32];
        let slot = 1;
        let svc = Arc::clone(&service);
        let pk = pubkey.clone();
        let sched = schedule.clone();
        let handle = tokio::spawn(async move {
            svc.sign_execution_payload_envelope_root(
                &envelope_object_root(),
                slot,
                &pk,
                &sched,
                &gvr,
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        handle.abort();
        let _ = handle.await;

        let second = service
            .sign_execution_payload_envelope_root(&[0x22u8; 32], slot, &pubkey, &schedule, &gvr)
            .await;
        match second {
            Err(SignerError::EnvelopeSlotAlreadySigned { slot: s }) => assert_eq!(s, slot),
            other => panic!("dropped future must retain the slot, got: {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_envelope_concurrent_same_slot_one_ok() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = Arc::new(
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled()),
        );
        let schedule = gloas_ptc_fork_schedule();
        let gvr = [0u8; 32];
        let slot = 7;
        let a = Arc::clone(&service);
        let b = Arc::clone(&service);
        let pk_a = pubkey.clone();
        let pk_b = pubkey.clone();
        let (r1, r2) = tokio::join!(
            a.sign_execution_payload_envelope_root(&[0x11u8; 32], slot, &pk_a, &schedule, &gvr),
            b.sign_execution_payload_envelope_root(&[0x22u8; 32], slot, &pk_b, &schedule, &gvr),
        );
        let oks = [&r1, &r2].iter().filter(|r| r.is_ok()).count();
        let refused = [&r1, &r2]
            .iter()
            .filter(|r| matches!(r, Err(SignerError::EnvelopeSlotAlreadySigned { slot: s }) if *s == slot))
            .count();
        assert_eq!(oks, 1, "exactly one concurrent envelope sign must succeed, got {r1:?} {r2:?}");
        assert_eq!(refused, 1, "the other concurrent sign must be refused, got {r1:?} {r2:?}");
    }

    #[tokio::test]
    async fn test_envelope_key_not_found_releases_slot_for_retry() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let composite = create_empty_composite_signer();
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(Arc::clone(&composite), slashing_db)
            .with_enablement(always_enabled());
        let schedule = gloas_ptc_fork_schedule();
        let gvr = [0u8; 32];
        let slot = 3;
        let first = service
            .sign_execution_payload_envelope_root(
                &envelope_object_root(),
                slot,
                &pubkey,
                &schedule,
                &gvr,
            )
            .await;
        assert!(
            matches!(first, Err(SignerError::KeyNotFound(_))),
            "expected KeyNotFound, got: {first:?}"
        );

        composite.add_local_key(secret_key);
        service
            .sign_execution_payload_envelope_root(&[0x22u8; 32], slot, &pubkey, &schedule, &gvr)
            .await
            .expect("KeyNotFound must release the slot so a later sign can proceed");
    }

    #[tokio::test]
    async fn test_envelope_doppelganger_releases_slot_for_retry() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let gate = Arc::new(std::sync::atomic::AtomicBool::new(false));
        struct FlipEnablement(Arc<std::sync::atomic::AtomicBool>);
        impl SigningEnablement for FlipEnablement {
            fn is_signing_enabled(&self, _pubkey: &PublicKey) -> bool {
                self.0.load(std::sync::atomic::Ordering::SeqCst)
            }

            fn voluntary_exit_only(&self) -> bool {
                false
            }

            fn blocked_by_doppelganger(&self, _pubkey: &PublicKey) -> bool {
                false
            }
        }
        let service = SignerService::for_test(signer, slashing_db)
            .with_enablement(Arc::new(FlipEnablement(Arc::clone(&gate))));
        let schedule = gloas_ptc_fork_schedule();
        let gvr = [0u8; 32];
        let slot = 4;
        let first = service
            .sign_execution_payload_envelope_root(
                &envelope_object_root(),
                slot,
                &pubkey,
                &schedule,
                &gvr,
            )
            .await;
        assert!(
            matches!(first, Err(SignerError::BlockedByDoppelganger)),
            "expected BlockedByDoppelganger, got: {first:?}"
        );

        gate.store(true, std::sync::atomic::Ordering::SeqCst);
        service
            .sign_execution_payload_envelope_root(&[0x22u8; 32], slot, &pubkey, &schedule, &gvr)
            .await
            .expect("doppelganger block must release the slot so a later sign can proceed");
    }

    #[tokio::test]
    async fn test_envelope_remote_error_retains_slot() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        struct RemoteErr;
        #[async_trait]
        impl Signer for RemoteErr {
            async fn sign(
                &self,
                _signing_root: &Root,
                _pubkey: &[u8; 48],
            ) -> Result<Signature, crypto::SigningError> {
                Err(crypto::SigningError::RemoteSignerError("ambiguous remote".into()))
            }
            fn public_keys(&self) -> Vec<[u8; 48]> {
                Vec::new()
            }
        }
        let composite = create_empty_composite_signer();
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(composite, slashing_db)
            .with_enablement(always_enabled())
            .with_sign_backend(Arc::new(RemoteErr));
        let schedule = gloas_ptc_fork_schedule();
        let gvr = [0u8; 32];
        let slot = 5;
        let first = service
            .sign_execution_payload_envelope_root(
                &envelope_object_root(),
                slot,
                &pubkey,
                &schedule,
                &gvr,
            )
            .await;
        assert!(
            matches!(first, Err(SignerError::SigningFailed(_))),
            "expected remote SigningFailed, got: {first:?}"
        );

        let second = service
            .sign_execution_payload_envelope_root(&[0x22u8; 32], slot, &pubkey, &schedule, &gvr)
            .await;
        match second {
            Err(SignerError::EnvelopeSlotAlreadySigned { slot: s }) => assert_eq!(s, slot),
            other => panic!("remote error must retain the slot, got: {other:?}"),
        }
    }

    #[test]
    fn test_unsupported_duty_from_signing_error() {
        let err: SignerError = SigningError::UnsupportedDuty { duty: "payload_attestation" }.into();
        match err {
            SignerError::UnsupportedDuty { duty } => assert_eq!(duty, "payload_attestation"),
            other => panic!("expected UnsupportedDuty, got: {other:?}"),
        }
    }

    // --- Sync committee signing tests ---

    #[tokio::test]
    async fn test_sign_sync_committee_message() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let beacon_block_root = [0x11; 32];
        let slot = SLOTS_PER_EPOCH * 15; // Altair epoch
        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];

        let result = service
            .sign_sync_committee_message(
                &beacon_block_root,
                slot,
                &pubkey,
                &schedule,
                &genesis_root,
            )
            .await;
        assert!(result.is_ok());

        let signature = result.unwrap();

        let domain =
            compute_domain(DOMAIN_SYNC_COMMITTEE, schedule.altair_fork_version, genesis_root);
        let signing_root = compute_signing_root(&beacon_block_root, domain);
        assert!(signature.verify(&pubkey, &signing_root).is_ok());
    }

    // --- ValidatorSigner trait tests ---

    #[tokio::test]
    async fn test_trait_sign_block_safe_proposal() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db.clone()).with_enablement(always_enabled());
        let trait_signer: &dyn ValidatorSigner = &service;

        let block_root = [0x11; 32];
        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];

        let result =
            trait_signer.sign_block(&block_root, 5, &pubkey, &schedule, &genesis_root).await;
        assert!(result.is_ok());

        let sig = result.unwrap();
        assert_eq!(sig.to_bytes().len(), 96);

        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let blocks = slashing_db.get_blocks(&pubkey_hex).expect("failed to get");
        assert_eq!(blocks.len(), 1);
    }

    #[tokio::test]
    async fn test_trait_sign_attestation_still_works() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db.clone()).with_enablement(always_enabled());
        let trait_signer: &dyn ValidatorSigner = &service;

        let attestation_data = create_test_attestation_data(100, 101);
        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];

        let result = trait_signer
            .sign_attestation(&attestation_data, &pubkey, &schedule, &genesis_root)
            .await;
        assert!(result.is_ok());

        let sig = result.unwrap();
        assert_eq!(sig.to_bytes().len(), 96);
    }

    /// Compile-level + runtime check that `ValidatorSigner` returns `crypto::Signature`.
    #[tokio::test]
    async fn test_validator_signer_trait_returns_typed_signature() {
        fn _assert_returns_signature<T: ValidatorSigner>(_: &T) {}

        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());
        _assert_returns_signature(&service);

        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];
        let trait_signer: &dyn ValidatorSigner = &service;
        let sig: Signature = trait_signer
            .sign_block(&[0x11; 32], 5, &pubkey, &schedule, &genesis_root)
            .await
            .expect("sign_block via trait");
        // Typed binding proves the trait surface is `Signature`, not `Vec<u8>`.
        let _: [u8; 96] = sig.to_bytes();
    }

    /// Concrete `SignerService` and `&dyn ValidatorSigner` share one method
    /// surface (single-surface RF4-12) — same-root re-sign yields identical bytes.
    ///
    /// BLS signing with a fixed key and root is deterministic; the second call
    /// is allowed by EIP-3076 same-root retry and must match the first.
    #[tokio::test]
    async fn test_trait_and_inherent_methods_are_the_same_function() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];
        let block_root = [0x22; 32];
        let slot = 7u64;

        // Concrete type (trait method in scope via `use super::*`).
        let via_concrete = service
            .sign_block(&block_root, slot, &pubkey, &schedule, &genesis_root)
            .await
            .expect("concrete");

        // Same service via trait object — no second API surface.
        let trait_signer: &dyn ValidatorSigner = &service;
        let via_trait = trait_signer
            .sign_block(&block_root, slot, &pubkey, &schedule, &genesis_root)
            .await
            .expect("trait object");

        assert_eq!(
            via_concrete.to_bytes(),
            via_trait.to_bytes(),
            "concrete and dyn trait object must return identical signature bytes"
        );
    }

    // --- Aggregation signing tests ---

    fn create_test_aggregate_and_proof(slot: Slot) -> eth_types::AggregateAndProof {
        eth_types::AggregateAndProof {
            aggregator_index: 42,
            aggregate: eth_types::Attestation {
                aggregation_bits: vec![0xff; 4],
                data: AttestationData {
                    slot,
                    index: 1,
                    beacon_block_root: [1u8; 32],
                    source: Checkpoint { epoch: slot / SLOTS_PER_EPOCH, root: [2u8; 32] },
                    target: Checkpoint { epoch: slot / SLOTS_PER_EPOCH + 1, root: [3u8; 32] },
                },
                signature: vec![0xaa; 96],
            },
            selection_proof: vec![0xbb; 96],
        }
    }

    #[tokio::test]
    async fn test_sign_selection_proof_success() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];
        let slot: Slot = 100;

        let result = service.sign_selection_proof(slot, &pubkey, &schedule, &genesis_root).await;
        assert!(result.is_ok());

        let signature = result.unwrap();

        let fork_name = eth_types::ForkName::from_epoch(slot / SLOTS_PER_EPOCH, &schedule);
        let fork_version = fork_name.fork_version(&schedule);
        let domain = compute_domain(eth_types::DOMAIN_SELECTION_PROOF, fork_version, genesis_root);
        let signing_root = compute_signing_root(&slot, domain);
        assert!(signature.verify(&pubkey, &signing_root).is_ok());
    }

    #[tokio::test]
    async fn test_sign_aggregate_and_proof_success() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];
        let agg_and_proof = create_test_aggregate_and_proof(100);

        let result = service
            .sign_aggregate_and_proof(&agg_and_proof, &pubkey, &schedule, &genesis_root)
            .await;
        assert!(result.is_ok());

        let signature = result.unwrap();

        let slot = agg_and_proof.aggregate.data.slot;
        let fork_name = eth_types::ForkName::from_epoch(slot / SLOTS_PER_EPOCH, &schedule);
        let fork_version = fork_name.fork_version(&schedule);
        let domain =
            compute_domain(eth_types::DOMAIN_AGGREGATE_AND_PROOF, fork_version, genesis_root);
        let signing_root = compute_signing_root(&agg_and_proof, domain);
        assert!(signature.verify(&pubkey, &signing_root).is_ok());
    }

    #[tokio::test]
    async fn overlong_aggregate_bits_are_rejected_without_panic() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());
        let schedule = create_test_fork_schedule();
        let mut agg = create_test_aggregate_and_proof(100);
        // 258 bytes is past Bitlist[2048] (257). `try_tree_hash_root` fails;
        // the panicking `tree_hash_root` wrapper must not run.
        agg.aggregate.aggregation_bits = vec![0xff; 258];
        let err = service
            .sign_aggregate_and_proof(&agg, &pubkey, &schedule, &[0xaa; 32])
            .await
            .expect_err("an over-long bitlist must not reach the legacy hasher");
        match err {
            SignerError::SigningFailed(msg) => {
                assert!(msg.contains("invalid aggregate"), "{msg}");
            }
            other => panic!("expected SigningFailed, got {other:?}"),
        }
    }

    fn aggregate_rejections(service: &SignerService, fork: eth_types::ForkName) -> u64 {
        service
            .metrics()
            .rejections
            .with_label_values(&[
                crate::metrics::rejection_reason::UNSUPPORTED_TYPE,
                crate::metrics::rejection_sign_type::AGGREGATE_AND_PROOF,
                crate::metrics::version_label(Some(fork)),
            ])
            .get()
    }

    #[tokio::test]
    async fn legacy_aggregate_at_electra_is_unsupported() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());
        let schedule = create_test_fork_schedule();
        for (fork, epoch) in [
            (eth_types::ForkName::Electra, schedule.electra_fork_epoch),
            (eth_types::ForkName::Fulu, schedule.fulu_fork_epoch),
        ] {
            let agg = create_test_aggregate_and_proof(epoch * SLOTS_PER_EPOCH);
            let err = service
                .sign_aggregate_and_proof(&agg, &pubkey, &schedule, &[0xaa; 32])
                .await
                .expect_err("a legacy aggregate signs the pre-Electra root");
            assert!(
                matches!(err, SignerError::UnsupportedDuty { duty: "aggregate_and_proof" }),
                "{fork:?}: got {err:?}"
            );
            assert_eq!(aggregate_rejections(&service, fork), 1, "{fork:?}");
        }
    }

    #[tokio::test]
    async fn legacy_aggregate_in_last_deneb_slot_still_signs() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());
        let schedule = create_test_fork_schedule();
        let agg =
            create_test_aggregate_and_proof(schedule.electra_fork_epoch * SLOTS_PER_EPOCH - 1);
        service
            .sign_aggregate_and_proof(&agg, &pubkey, &schedule, &[0xaa; 32])
            .await
            .expect("Deneb keeps the legacy aggregate");
    }

    #[tokio::test]
    async fn overlong_electra_aggregate_bits_are_rejected_without_panic() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());
        let schedule = create_test_fork_schedule();
        let mut agg =
            create_test_electra_aggregate_and_proof(schedule.electra_fork_epoch * SLOTS_PER_EPOCH);
        // 16386 bytes is past Bitlist[131072] (16385). The panicking
        // `tree_hash_root` wrapper must not run.
        agg.aggregate.aggregation_bits = vec![0xff; 16386];
        // A spawned task turns a panic into a `JoinError`, so the assertion
        // below fails on a panic too.
        let joined = tokio::spawn(async move {
            service.sign_electra_aggregate_and_proof(&agg, &pubkey, &schedule, &[0xaa; 32]).await
        })
        .await;
        assert!(
            matches!(
                &joined,
                Ok(Err(SignerError::SigningFailed(msg))) if msg.contains("invalid electra aggregate")
            ),
            "an over-long Electra bitlist must be refused, got {joined:?}"
        );
    }

    #[test]
    fn test_is_aggregator_reexported() {
        assert!(is_aggregator(0, &[0xaa; 96]));
        assert!(is_aggregator(1, &[0xaa; 96]));
    }

    #[test]
    fn signer_reexports_is_aggregator_from_eth_types() {
        assert!(eth_types::is_aggregator(1, &[0x00; 96]));
    }

    fn create_test_electra_aggregate_and_proof(slot: Slot) -> eth_types::ElectraAggregateAndProof {
        eth_types::ElectraAggregateAndProof {
            aggregator_index: 42,
            aggregate: eth_types::ElectraAttestation {
                aggregation_bits: vec![0xff; 4],
                data: AttestationData {
                    slot,
                    index: 0,
                    beacon_block_root: [1u8; 32],
                    source: Checkpoint { epoch: slot / SLOTS_PER_EPOCH, root: [2u8; 32] },
                    target: Checkpoint { epoch: slot / SLOTS_PER_EPOCH + 1, root: [3u8; 32] },
                },
                signature: vec![0xaa; 96],
                committee_bits: vec![0x01, 0, 0, 0, 0, 0, 0, 0],
            },
            selection_proof: vec![0xbb; 96],
        }
    }

    #[tokio::test]
    async fn test_sign_electra_aggregate_and_proof_success() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];
        let slot = schedule.electra_fork_epoch * SLOTS_PER_EPOCH;
        let agg_and_proof = create_test_electra_aggregate_and_proof(slot);

        let result = service
            .sign_electra_aggregate_and_proof(&agg_and_proof, &pubkey, &schedule, &genesis_root)
            .await;
        assert!(result.is_ok());

        let signature = result.unwrap();

        let fork_name = eth_types::ForkName::from_epoch(slot / SLOTS_PER_EPOCH, &schedule);
        let fork_version = fork_name.fork_version(&schedule);
        let domain =
            compute_domain(eth_types::DOMAIN_AGGREGATE_AND_PROOF, fork_version, genesis_root);
        let signing_root = compute_signing_root(&agg_and_proof, domain);
        assert!(signature.verify(&pubkey, &signing_root).is_ok());
    }

    #[tokio::test]
    async fn test_sign_aggregate_and_proof_root_success() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];
        let slot: Slot = 100;
        let object_root: Root = [0x33; 32];

        let result = service
            .sign_aggregate_and_proof_root(&object_root, slot, &pubkey, &schedule, &genesis_root)
            .await;
        assert!(result.is_ok());

        let signature = result.unwrap();
        let ctx = SigningCtx { fork_schedule: &schedule, genesis_validators_root: genesis_root };
        let signing_root =
            signing_root_for(&DutyRef::AggregateAndProofRoot { root: &object_root, slot }, &ctx);
        assert!(signature.verify(&pubkey, &signing_root).is_ok());
    }

    // --- Voluntary exit signing tests ---

    #[tokio::test]
    async fn test_sign_voluntary_exit_success() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];
        let exit = eth_types::VoluntaryExit { epoch: 5, validator_index: 42 };

        let result = service.sign_voluntary_exit(&exit, &pubkey, &schedule, &genesis_root).await;
        assert!(result.is_ok());

        let signature = result.unwrap();

        let fork_name = eth_types::ForkName::from_epoch(exit.epoch, &schedule);
        let fork_version = fork_name.fork_version(&schedule);
        let domain = compute_domain(eth_types::DOMAIN_VOLUNTARY_EXIT, fork_version, genesis_root);
        let signing_root = compute_signing_root(&exit, domain);
        assert!(signature.verify(&pubkey, &signing_root).is_ok());
    }

    #[tokio::test]
    async fn test_sign_voluntary_exit_electra_epoch_uses_capella_fork_version() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];
        // Epoch 55 is in the Electra era (electra_fork_epoch=50)
        let exit = eth_types::VoluntaryExit { epoch: 55, validator_index: 99 };

        let result = service.sign_voluntary_exit(&exit, &pubkey, &schedule, &genesis_root).await;
        assert!(result.is_ok());

        let signature = result.unwrap();

        // EIP-7044: still capped at Capella even in Electra
        let capella_fork_version = schedule.capella_fork_version;
        let domain =
            compute_domain(eth_types::DOMAIN_VOLUNTARY_EXIT, capella_fork_version, genesis_root);
        let signing_root = compute_signing_root(&exit, domain);
        assert!(
            signature.verify(&pubkey, &signing_root).is_ok(),
            "EIP-7044: voluntary exit at Electra epoch must use Capella fork version"
        );
    }

    #[tokio::test]
    async fn test_sign_voluntary_exit_pre_capella_uses_actual_fork_version() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];
        // Epoch 15 is in the Altair era (altair=10, bellatrix=20) — pre-Capella, no cap
        let exit = eth_types::VoluntaryExit { epoch: 15, validator_index: 7 };

        let result = service.sign_voluntary_exit(&exit, &pubkey, &schedule, &genesis_root).await;
        assert!(result.is_ok());

        let signature = result.unwrap();

        let altair_fork_version = schedule.altair_fork_version;
        let domain =
            compute_domain(eth_types::DOMAIN_VOLUNTARY_EXIT, altair_fork_version, genesis_root);
        let signing_root = compute_signing_root(&exit, domain);
        assert!(
            signature.verify(&pubkey, &signing_root).is_ok(),
            "Pre-Capella voluntary exit should use the actual fork version (Altair)"
        );
    }

    #[tokio::test]
    async fn test_sign_voluntary_exit_deneb_epoch_uses_capella_fork_version() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];
        // Epoch 45 is in the Deneb era (deneb_fork_epoch=40, electra_fork_epoch=50)
        let exit = eth_types::VoluntaryExit { epoch: 45, validator_index: 42 };

        let result = service.sign_voluntary_exit(&exit, &pubkey, &schedule, &genesis_root).await;
        assert!(result.is_ok());

        let signature = result.unwrap();

        // EIP-7044: voluntary exit fork version MUST be capped at Capella
        let capella_fork_version = schedule.capella_fork_version;
        let domain =
            compute_domain(eth_types::DOMAIN_VOLUNTARY_EXIT, capella_fork_version, genesis_root);
        let signing_root = compute_signing_root(&exit, domain);
        assert!(
            signature.verify(&pubkey, &signing_root).is_ok(),
            "EIP-7044: voluntary exit at Deneb epoch must use Capella fork version"
        );
    }

    // --- Builder registration signing tests ---

    fn create_test_registration() -> ValidatorRegistrationV1 {
        ValidatorRegistrationV1 {
            fee_recipient: [0xab; 20],
            gas_limit: 30_000_000,
            timestamp: 1_700_000_000,
            pubkey: [0xcd; 48],
        }
    }

    #[tokio::test]
    async fn test_sign_builder_registration_success() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let registration = create_test_registration();
        let fork_version = [0x01, 0x00, 0x00, 0x00];

        let result = service.sign_builder_registration(&registration, &pubkey, fork_version).await;
        assert!(result.is_ok());

        let signature = result.unwrap();

        let zeroed_genesis_root = [0u8; 32];
        let domain = compute_domain(
            eth_types::DOMAIN_APPLICATION_BUILDER,
            fork_version,
            zeroed_genesis_root,
        );
        let signing_root = compute_signing_root(&registration, domain);
        assert!(signature.verify(&pubkey, &signing_root).is_ok());
    }

    // --- CompositeSigner integration: dynamically added keys work ---

    #[tokio::test]
    async fn test_dynamically_added_key_is_signable() {
        let signer = create_empty_composite_signer();
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service =
            SignerService::for_test(signer.clone(), slashing_db).with_enablement(always_enabled());

        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();

        // Key is not in signer yet — signing should fail
        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];
        let result = service.sign_randao_reveal(5, &pubkey, &schedule, &genesis_root).await;
        assert!(result.is_err());

        // Add key dynamically (simulating keymanager API import)
        signer.add_local_key(secret_key);

        // Now signing should succeed
        let result = service.sign_randao_reveal(5, &pubkey, &schedule, &genesis_root).await;
        assert!(result.is_ok());
    }

    // --- Sync committee selection proof / contribution tests ---

    #[tokio::test]
    async fn test_sign_sync_committee_selection_proof() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let slot: Slot = 100;
        let subcommittee_index: u64 = 2;
        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];

        let result = service
            .sign_sync_committee_selection_proof(
                slot,
                subcommittee_index,
                &pubkey,
                &schedule,
                &genesis_root,
            )
            .await;
        assert!(result.is_ok());

        let signature = result.unwrap();

        let epoch = slot / SLOTS_PER_EPOCH;
        let fork_name = eth_types::ForkName::from_epoch(epoch, &schedule);
        let fork_version = fork_name.fork_version(&schedule);
        let domain =
            compute_domain(DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF, fork_version, genesis_root);
        let selection_data = SyncAggregatorSelectionData { slot, subcommittee_index };
        let signing_root = compute_signing_root(&selection_data, domain);
        assert!(signature.verify(&pubkey, &signing_root).is_ok());
    }

    #[tokio::test]
    async fn test_sign_contribution_and_proof() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));

        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let schedule = create_test_fork_schedule();
        let genesis_root = [0xaa; 32];

        let contribution_and_proof = ContributionAndProof {
            aggregator_index: 42,
            contribution: eth_types::SyncCommitteeContribution {
                slot: 100,
                beacon_block_root: [0x11; 32],
                subcommittee_index: 2,
                aggregation_bits: vec![0xff; 16],
                signature: vec![0xbb; 96],
            },
            selection_proof: vec![0xcc; 96],
        };

        let result = service
            .sign_contribution_and_proof(&contribution_and_proof, &pubkey, &schedule, &genesis_root)
            .await;
        assert!(result.is_ok());

        let signature = result.unwrap();

        let epoch = contribution_and_proof.contribution.slot / SLOTS_PER_EPOCH;
        let fork_name = eth_types::ForkName::from_epoch(epoch, &schedule);
        let fork_version = fork_name.fork_version(&schedule);
        let domain = compute_domain(DOMAIN_CONTRIBUTION_AND_PROOF, fork_version, genesis_root);
        let signing_root = compute_signing_root(&contribution_and_proof, domain);
        assert!(signature.verify(&pubkey, &signing_root).is_ok());
    }

    // --- COR-01 Tests: Per-validator signing mutex ---

    #[test]
    fn test_validator_lock_map_returns_same_lock_for_same_key() {
        let map = ValidatorLockMap::new();
        let pk = [1u8; 48];
        let lock1 = map.get(&pk);
        let lock2 = map.get(&pk);
        assert!(Arc::ptr_eq(&lock1, &lock2));
    }

    #[test]
    fn test_validator_lock_map_returns_different_locks_for_different_keys() {
        let map = ValidatorLockMap::new();
        let pk1 = [1u8; 48];
        let pk2 = [2u8; 48];
        let lock1 = map.get(&pk1);
        let lock2 = map.get(&pk2);
        assert!(!Arc::ptr_eq(&lock1, &lock2));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_concurrent_signing_same_validator_serialized() {
        use tokio::sync::Barrier;

        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service = Arc::new(
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled()),
        );
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];
        let barrier = Arc::new(Barrier::new(2));

        // Task A: (source=59, target=60), Task B: (source=58, target=60)
        // Same target, different source = double-vote attempt.
        // The per-validator mutex serializes access so the second task sees
        // the first's record and gets rejected by slashing protection.
        let data_a = create_test_attestation_data(59, 60);
        let data_b = create_test_attestation_data(58, 60);

        let mut handles = vec![];
        for d in [data_a, data_b] {
            let service = service.clone();
            let pk = pubkey.clone();
            let f = fork_schedule.clone();
            let barrier = barrier.clone();

            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                service.sign_attestation(&d, &pk, &f, &genesis_root).await
            }));
        }

        let mut results = vec![];
        for h in handles {
            results.push(h.await.unwrap());
        }

        let successes = results.iter().filter(|r| r.is_ok()).count();
        let failures = results.iter().filter(|r| r.is_err()).count();
        assert_eq!(successes, 1, "exactly one concurrent attestation must succeed");
        assert_eq!(failures, 1, "exactly one concurrent attestation must be rejected");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_concurrent_signing_different_validators_parallel() {
        use tokio::sync::Barrier;

        let sk1 = SecretKey::generate();
        let sk2 = SecretKey::generate();
        let pk1 = sk1.public_key();
        let pk2 = sk2.public_key();

        let mut manager = KeyManager::new();
        manager.insert(sk1);
        manager.insert(sk2);
        let signer = Arc::new(CompositeSigner::new(LocalSigner::new(manager)));
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service = Arc::new(
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled()),
        );
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];
        let barrier = Arc::new(Barrier::new(2));

        let mut handles = vec![];
        for (pk, epoch) in [(pk1, 60u64), (pk2, 60)] {
            let service = service.clone();
            let f = fork_schedule.clone();
            let barrier = barrier.clone();

            handles.push(tokio::spawn(async move {
                barrier.wait().await;
                let data = create_test_attestation_data(epoch - 1, epoch);
                service.sign_attestation(&data, &pk, &f, &genesis_root).await
            }));
        }

        for h in handles {
            let result = h.await.unwrap();
            assert!(result.is_ok(), "parallel signing should succeed: {:?}", result.err());
        }
    }

    #[tokio::test]
    async fn test_signing_failure_does_not_commit_phantom_row() {
        // M-1 fix: when signing fails, the staged slashing-DB row must be rolled back
        // so no phantom entry remains.  Before the fix, this test would find a row.
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();

        // Signer with no keys — signing will fail with KeyNotFound.
        let empty_signer = create_empty_composite_signer();
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("failed to open db"));
        let service = SignerService::for_test(empty_signer, slashing_db.clone())
            .with_enablement(always_enabled());
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];

        let data = create_test_attestation_data(59, 60);
        let result = service.sign_attestation(&data, &pubkey, &fork_schedule, &genesis_root).await;
        assert!(result.is_err(), "expected signing failure when key is absent");

        match result.err().unwrap() {
            SignerError::KeyNotFound(_) | SignerError::SigningFailed(_) => {}
            other => panic!("expected signing failure, got: {other}"),
        }

        // M-1 fix: the staged row must have been rolled back — DB must be empty.
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let attestations =
            slashing_db.get_attestations(&pubkey_hex).expect("failed to query slashing db");
        assert!(
            attestations.is_empty(),
            "M-1 fix: no phantom row must be committed after signing failure; found: {attestations:?}"
        );
    }

    #[tokio::test]
    async fn test_db_error_returns_error_not_silent_success() {
        let dir = tempfile::tempdir().expect("failed to create tempdir");
        let db_path = dir.path().join("slashing.sqlite");
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];

        // Record one valid attestation via a first service instance, then drop it
        {
            let sk = SecretKey::generate();
            let pk = sk.public_key();
            let signer = create_test_composite_signer_with_key(sk);
            let slashing_db = Arc::new(SlashingDb::open(&db_path).expect("failed to open db"));
            let service =
                SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());
            let data = create_test_attestation_data(59, 60);
            let result = service.sign_attestation(&data, &pk, &fork_schedule, &genesis_root).await;
            assert!(result.is_ok(), "first attestation should succeed");
        }
        // Connection is dropped, flushing WAL to disk

        // Corrupt the SQLite database file and remove WAL/SHM sidecars
        std::fs::write(&db_path, b"corrupted").expect("failed to corrupt db");
        let wal_path = db_path.with_extension("sqlite-wal");
        let shm_path = db_path.with_extension("sqlite-shm");
        let _ = std::fs::remove_file(&wal_path);
        let _ = std::fs::remove_file(&shm_path);

        // Open a new service from the corrupted database
        let sk2 = SecretKey::generate();
        let pk2 = sk2.public_key();
        let signer = create_test_composite_signer_with_key(sk2);
        let corrupted_db = SlashingDb::open(&db_path);

        // Fail-closed in BOTH branches — no vacuous pass (RF1-02 / F124).
        match corrupted_db {
            Ok(db) => {
                // SQLite may open a corrupt file and surface the error on first query.
                let service =
                    SignerService::for_test(signer, Arc::new(db)).with_enablement(always_enabled());
                let data = create_test_attestation_data(60, 61);
                let result =
                    service.sign_attestation(&data, &pk2, &fork_schedule, &genesis_root).await;
                assert!(
                    result.is_err(),
                    "DB error on sign must propagate (fail-closed), not be swallowed; got {result:?}"
                );
            }
            Err(open_err) => {
                // Opening itself rejected the corrupt file — also fail-closed.
                // Assert unconditionally so this branch cannot pass vacuously
                // when open fails (the pre-RF1-02 form had an empty `if let Ok`
                // else arm).
                let msg = open_err.to_string().to_lowercase();
                assert!(
                    msg.contains("corrupt")
                        || msg.contains("empty")
                        || msg.contains("database")
                        || msg.contains("sqlite")
                        || msg.contains("header")
                        || msg.contains("inspect"),
                    "SlashingDb::open must fail closed on corrupted file with a \
                     recognizable error; got: {open_err}"
                );
            }
        }
    }

    // ── SEC-2a: production SignerService consults SigningEnablement ─────────

    /// Enablement mock that denies every pubkey.
    struct DenyAllEnablement;
    impl SigningEnablement for DenyAllEnablement {
        fn is_signing_enabled(&self, _pubkey: &PublicKey) -> bool {
            false
        }

        fn voluntary_exit_only(&self) -> bool {
            false
        }

        fn blocked_by_doppelganger(&self, _pubkey: &PublicKey) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn test_sign_block_refused_when_enablement_false() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(signer, Arc::clone(&slashing_db))
            .with_enablement(Arc::new(DenyAllEnablement));
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];

        let result =
            service.sign_block(&[0x11; 32], 100, &pubkey, &fork_schedule, &genesis_root).await;

        assert!(
            matches!(result, Err(SignerError::BlockedByDoppelganger)),
            "closed enablement must refuse block signing; got: {result:?}"
        );

        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let blocks = slashing_db.get_blocks(&pubkey_hex).expect("query blocks");
        assert!(
            blocks.is_empty(),
            "closed enablement must not stage/commit a slashing row; found: {blocks:?}"
        );
    }

    #[tokio::test]
    async fn test_sign_attestation_refused_when_enablement_false() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(signer, Arc::clone(&slashing_db))
            .with_enablement(Arc::new(DenyAllEnablement));
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];
        let data = create_test_attestation_data(10, 11);

        let result = service.sign_attestation(&data, &pubkey, &fork_schedule, &genesis_root).await;

        assert!(
            matches!(result, Err(SignerError::BlockedByDoppelganger)),
            "closed enablement must refuse attestation signing; got: {result:?}"
        );

        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let attestations = slashing_db.get_attestations(&pubkey_hex).expect("query attestations");
        assert!(
            attestations.is_empty(),
            "closed enablement must not stage/commit a slashing row; found: {attestations:?}"
        );
    }

    #[tokio::test]
    async fn test_default_enablement_is_fail_closed_for_unknown_key() {
        // Un-wired SignerService::new must refuse every key (fail-closed default).
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(signer, Arc::clone(&slashing_db));
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];

        let block =
            service.sign_block(&[0x22; 32], 200, &pubkey, &fork_schedule, &genesis_root).await;
        assert!(
            matches!(block, Err(SignerError::BlockedByDoppelganger)),
            "default enablement must fail closed for block; got: {block:?}"
        );

        let data = create_test_attestation_data(20, 21);
        let att = service.sign_attestation(&data, &pubkey, &fork_schedule, &genesis_root).await;
        assert!(
            matches!(att, Err(SignerError::BlockedByDoppelganger)),
            "default enablement must fail closed for attestation; got: {att:?}"
        );

        // Codify PRD §6.3: FailClosedDefault for bool is false.
        assert!(!<bool as FailClosedDefault>::default_when_unknown());
    }

    #[tokio::test]
    async fn test_enablement_check_precedes_slashing_stage() {
        // When enablement is closed, stage is never reached: a different signing
        // root at a pre-seeded slot would be SlashingBlocked *if*
        // stage ran; we assert the error is BlockedByDoppelganger instead, and
        // that the pre-seeded row count is unchanged.
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));

        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let gvr = [0xaa; 32];
        slashing_db
            .check_and_record_block(&pubkey_hex, 50, Some(hex::encode([0xaa; 32])), &gvr)
            .expect("seed block row");

        let service = SignerService::for_test(signer, Arc::clone(&slashing_db))
            .with_enablement(Arc::new(DenyAllEnablement));
        let fork_schedule = create_test_fork_schedule_for_attestation();

        // Different root at same slot: would be SlashingBlocked if stage ran.
        let result = service.sign_block(&[0xbb; 32], 50, &pubkey, &fork_schedule, &gvr).await;

        assert!(
            matches!(result, Err(SignerError::BlockedByDoppelganger)),
            "enablement must refuse before stage; got: {result:?} \
             (SlashingBlocked would mean stage ran first)"
        );

        // Only the pre-seeded row should exist (no additional stage/commit).
        let blocks = slashing_db.get_blocks(&pubkey_hex).expect("query blocks");
        assert_eq!(
            blocks.len(),
            1,
            "enablement denial must not add a slashing row; found: {blocks:?}"
        );
    }

    /// Returns true on the first `is_signing_enabled` call, false thereafter.
    /// Models Safe→Detected between the early check and the under-lock re-check.
    struct AllowOnceThenDeny {
        remaining: std::sync::atomic::AtomicUsize,
    }
    impl AllowOnceThenDeny {
        fn new() -> Self {
            Self { remaining: std::sync::atomic::AtomicUsize::new(1) }
        }
    }
    impl SigningEnablement for AllowOnceThenDeny {
        fn is_signing_enabled(&self, _pubkey: &PublicKey) -> bool {
            // try_update: first caller sees 1 → true, subsequent → false.
            // Stable since the 1.99 rename of `fetch_update` (CI's stable).
            self.remaining
                .try_update(
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                    |n| Some(n.saturating_sub(1)),
                )
                .map(|prev| prev > 0)
                .unwrap_or(false)
        }

        fn voluntary_exit_only(&self) -> bool {
            false
        }

        fn blocked_by_doppelganger(&self, _pubkey: &PublicKey) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn test_enablement_rechecked_under_lock_for_block() {
        // Without under-lock re-check, the early allow would let stage run.
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(signer, Arc::clone(&slashing_db))
            .with_enablement(Arc::new(AllowOnceThenDeny::new()));
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];

        let result =
            service.sign_block(&[0xcc; 32], 300, &pubkey, &fork_schedule, &genesis_root).await;

        assert!(
            matches!(result, Err(SignerError::BlockedByDoppelganger)),
            "under-lock re-check must refuse after early allow; got: {result:?}"
        );
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let blocks = slashing_db.get_blocks(&pubkey_hex).expect("query blocks");
        assert!(blocks.is_empty(), "under-lock denial must not stage a row; found: {blocks:?}");
    }

    #[tokio::test]
    async fn test_enablement_rechecked_under_lock_for_attestation() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(signer, Arc::clone(&slashing_db))
            .with_enablement(Arc::new(AllowOnceThenDeny::new()));
        let fork_schedule = create_test_fork_schedule_for_attestation();
        let genesis_root = [0xaa; 32];
        let data = create_test_attestation_data(30, 31);

        let result = service.sign_attestation(&data, &pubkey, &fork_schedule, &genesis_root).await;

        assert!(
            matches!(result, Err(SignerError::BlockedByDoppelganger)),
            "under-lock re-check must refuse after early allow; got: {result:?}"
        );
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let attestations = slashing_db.get_attestations(&pubkey_hex).expect("query attestations");
        assert!(
            attestations.is_empty(),
            "under-lock denial must not stage a row; found: {attestations:?}"
        );
    }

    /// Characterization: every schedule-aware `SignerService` method derives its
    /// root via `signing_root_for` — proven by verifying the signature against
    /// the shared helper under a non-default fork schedule.
    #[tokio::test]
    async fn test_all_sign_methods_derive_roots_via_signing_root_for() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        // Compressed, non-default schedule so an accidental hardcoded fork fails.
        let schedule = ForkSchedule {
            genesis_fork_version: [0x10, 0, 0, 0],
            altair_fork_epoch: 10,
            altair_fork_version: [0x11, 0, 0, 0],
            bellatrix_fork_epoch: 20,
            bellatrix_fork_version: [0x12, 0, 0, 0],
            capella_fork_epoch: 30,
            capella_fork_version: [0x13, 0, 0, 0],
            deneb_fork_epoch: 40,
            deneb_fork_version: [0x14, 0, 0, 0],
            electra_fork_epoch: 50,
            electra_fork_version: [0x15, 0, 0, 0],
            fulu_fork_epoch: 60,
            fulu_fork_version: [0x16, 0, 0, 0],
            gloas_fork_epoch: u64::MAX,
            gloas_fork_version: [0x17, 0, 0, 0],
        };
        let gvr: Root = [0xbb; 32];
        let ctx = SigningCtx { fork_schedule: &schedule, genesis_validators_root: gvr };

        // Attestation at Altair.
        let att = create_test_attestation_data(9, 10);
        let sig = service.sign_attestation(&att, &pubkey, &schedule, &gvr).await.unwrap();
        let root = signing_root_for(&DutyRef::Attestation(&att), &ctx);
        assert!(sig.verify(&pubkey, &root).is_ok(), "attestation root must match signing_root_for");

        // Block at Capella.
        let block_root: Root = [0x11; 32];
        let slot = 30 * SLOTS_PER_EPOCH;
        let sig = service.sign_block(&block_root, slot, &pubkey, &schedule, &gvr).await.unwrap();
        let root = signing_root_for(&DutyRef::BlockRoot { root: &block_root, slot }, &ctx);
        assert!(sig.verify(&pubkey, &root).is_ok(), "block root must match signing_root_for");

        // RANDAO at Deneb.
        let epoch = 45u64;
        let sig = service.sign_randao_reveal(epoch, &pubkey, &schedule, &gvr).await.unwrap();
        let root = signing_root_for(&DutyRef::Randao(epoch), &ctx);
        assert!(sig.verify(&pubkey, &root).is_ok(), "randao root must match signing_root_for");

        // Voluntary exit post-Capella (auto Capella-cap).
        let exit = VoluntaryExit { epoch: 55, validator_index: 1 };
        let sig = service.sign_voluntary_exit(&exit, &pubkey, &schedule, &gvr).await.unwrap();
        let root = signing_root_for(&DutyRef::VoluntaryExit(&exit), &ctx);
        assert!(
            sig.verify(&pubkey, &root).is_ok(),
            "voluntary exit root must match signing_root_for (Capella-capped)"
        );

        // Builder registration preserves caller-supplied fork version.
        let reg = ValidatorRegistrationV1 {
            fee_recipient: [0xab; 20],
            gas_limit: 30_000_000,
            timestamp: 1,
            pubkey: pubkey.to_bytes(),
        };
        let builder_fv = [0x99, 0, 0, 0];
        let sig = service.sign_builder_registration(&reg, &pubkey, builder_fv).await.unwrap();
        let root = crypto::signing_root_with_fork_version(
            &reg,
            eth_types::DOMAIN_APPLICATION_BUILDER,
            builder_fv,
            [0u8; 32],
        );
        assert!(
            sig.verify(&pubkey, &root).is_ok(),
            "builder registration must preserve per-transport fork version"
        );

        let ptc = gloas_ptc_fixture();
        let sig = service.sign_payload_attestation(&ptc, &pubkey, &schedule, &gvr).await.unwrap();
        let root = signing_root_for(&DutyRef::PtcAttestation(&ptc), &ctx);
        assert!(
            sig.verify(&pubkey, &root).is_ok(),
            "payload attestation root must match signing_root_for"
        );

        let prefs = gloas_prefs_fixture();
        let sig =
            service.sign_proposer_preferences(&prefs, &pubkey, &schedule, &gvr).await.unwrap();
        let root = signing_root_for(&DutyRef::ProposerPreferences(&prefs), &ctx);
        assert!(
            sig.verify(&pubkey, &root).is_ok(),
            "proposer preferences root must match signing_root_for"
        );

        let env_root: Root = [0x42; 32];
        let env_slot = 50 * SLOTS_PER_EPOCH;
        let sig = service
            .sign_execution_payload_envelope_root(&env_root, env_slot, &pubkey, &schedule, &gvr)
            .await
            .unwrap();
        let root = signing_root_for(
            &DutyRef::ExecutionPayloadEnvelopeRoot { root: &env_root, slot: env_slot },
            &ctx,
        );
        assert!(sig.verify(&pubkey, &root).is_ok(), "envelope root must match signing_root_for");

        let agg_root: Root = [0x33; 32];
        let agg_slot = 50 * SLOTS_PER_EPOCH;
        let sig = service
            .sign_aggregate_and_proof_root(&agg_root, agg_slot, &pubkey, &schedule, &gvr)
            .await
            .unwrap();
        let root = signing_root_for(
            &DutyRef::AggregateAndProofRoot { root: &agg_root, slot: agg_slot },
            &ctx,
        );
        assert!(
            sig.verify(&pubkey, &root).is_ok(),
            "aggregate-and-proof root must match signing_root_for"
        );
    }

    // -------------------------------------------------------------------------
    // RF4-04: sign_nonslashable helper (timeout, no-lock, no-row, error parity)
    // -------------------------------------------------------------------------

    /// Backend that sleeps before signing — used to exercise sign timeout.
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
        ) -> Result<Signature, crypto::SigningError> {
            tokio::time::sleep(self.sleep).await;
            self.inner.sign(signing_root, pubkey).await
        }

        fn public_keys(&self) -> Vec<[u8; 48]> {
            self.inner.public_keys()
        }
    }

    /// A hung backend must fail a non-slashable sign after the configured timeout.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_nonslashable_sign_times_out_against_hung_backend() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let mut km = KeyManager::new();
        km.insert(secret_key);
        let slow: Arc<dyn Signer> =
            Arc::new(SlowSigner { inner: LocalSigner::new(km), sleep: Duration::from_millis(400) });
        // Composite can be empty: non-slashable path uses sign_backend override.
        let composite = create_empty_composite_signer();
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(composite, slashing_db)
            .with_enablement(always_enabled())
            .with_sign_timeout(Duration::from_millis(50))
            .with_sign_backend(slow);

        let schedule = create_test_fork_schedule();
        let gvr = [0xaa; 32];
        let result = service.sign_randao_reveal(5, &pubkey, &schedule, &gvr).await;

        assert!(
            matches!(
                result,
                Err(SignerError::SigningFailed(ref msg)) if msg.contains("timed out")
            ),
            "expected SigningFailed containing 'timed out', got: {result:?}"
        );
    }

    /// Holding the per-validator lock must not deadlock a non-slashable sign
    /// (helper must not take the lock).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_nonslashable_helper_takes_no_validator_lock() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let pubkey_bytes = pubkey.to_bytes();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        // Hold the per-validator lock. If sign_nonslashable tried to acquire it,
        // this would deadlock (tokio Mutex is not reentrant on the same task).
        let lock = service.validator_locks.get(&pubkey_bytes);
        let _guard = lock.lock().await;

        let schedule = create_test_fork_schedule();
        let gvr = [0xaa; 32];
        let result = tokio::time::timeout(
            Duration::from_millis(500),
            service.sign_randao_reveal(5, &pubkey, &schedule, &gvr),
        )
        .await;

        assert!(result.is_ok(), "non-slashable sign must not block on validator lock");
        assert!(result.unwrap().is_ok(), "sign must succeed while lock is held by caller");
    }

    /// Non-slashable helper must not write any slashing-DB row.
    #[tokio::test]
    async fn test_nonslashable_helper_writes_no_slashing_row() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(signer, Arc::clone(&slashing_db))
            .with_enablement(always_enabled());

        let schedule = create_test_fork_schedule();
        let gvr = [0xaa; 32];
        let contribution = make_minimal_contribution_and_proof(100);

        service.sign_randao_reveal(5, &pubkey, &schedule, &gvr).await.expect("randao");
        service
            .sign_sync_committee_message(&[0x11; 32], 100, &pubkey, &schedule, &gvr)
            .await
            .expect("sync message");
        service.sign_selection_proof(100, &pubkey, &schedule, &gvr).await.expect("selection");
        let agg = create_test_aggregate_and_proof(100);
        service.sign_aggregate_and_proof(&agg, &pubkey, &schedule, &gvr).await.expect("aggregate");
        let electra_agg = create_test_electra_aggregate_and_proof(100);
        service
            .sign_electra_aggregate_and_proof(&electra_agg, &pubkey, &schedule, &gvr)
            .await
            .expect("electra aggregate");
        let exit = VoluntaryExit { epoch: 10, validator_index: 1 };
        service.sign_voluntary_exit(&exit, &pubkey, &schedule, &gvr).await.expect("exit");
        let reg = create_test_registration();
        service.sign_builder_registration(&reg, &pubkey, [0; 4]).await.expect("builder");
        service
            .sign_sync_committee_selection_proof(100, 0, &pubkey, &schedule, &gvr)
            .await
            .expect("sync selection");
        service
            .sign_contribution_and_proof(&contribution, &pubkey, &schedule, &gvr)
            .await
            .expect("contribution");
        service
            .sign_payload_attestation(&gloas_ptc_fixture(), &pubkey, &schedule, &gvr)
            .await
            .expect("payload attestation");
        service
            .sign_proposer_preferences(&gloas_prefs_fixture(), &pubkey, &schedule, &gvr)
            .await
            .expect("proposer preferences");
        service
            .sign_execution_payload_envelope_root(&[0x42; 32], 100, &pubkey, &schedule, &gvr)
            .await
            .expect("execution payload envelope");
        service
            .sign_aggregate_and_proof_root(&[0x33; 32], 100, &pubkey, &schedule, &gvr)
            .await
            .expect("aggregate and proof root");

        let blocks = slashing_db.get_blocks(&pubkey_hex).expect("get_blocks");
        let attestations = slashing_db.get_attestations(&pubkey_hex).expect("get_attestations");
        assert!(blocks.is_empty(), "non-slashable must not write block rows; found: {blocks:?}");
        assert!(
            attestations.is_empty(),
            "non-slashable must not write attestation rows; found: {attestations:?}"
        );
    }

    /// ARCH-5c / ARCH-P1-6: both facades classify the same four non-slashable
    /// outcomes the same way. Return types stay distinct (`SigningGateError` vs
    /// `SignerError`); only the class must match.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum NonSlashableClass {
        Success,
        TimedOut,
        KeyNotFound,
        Backend,
    }

    fn classify_gate_nonslashable(result: Result<Vec<u8>, SigningGateError>) -> NonSlashableClass {
        match result {
            Ok(_) => NonSlashableClass::Success,
            Err(SigningGateError::SigningFailed(ref msg)) if msg.contains("timed out") => {
                NonSlashableClass::TimedOut
            }
            Err(SigningGateError::KeyNotFound) => NonSlashableClass::KeyNotFound,
            Err(SigningGateError::SigningFailed(_)) => NonSlashableClass::Backend,
            other => panic!("unexpected gate non-slashable outcome: {other:?}"),
        }
    }

    fn classify_service_nonslashable(result: Result<Signature, SignerError>) -> NonSlashableClass {
        match result {
            Ok(_) => NonSlashableClass::Success,
            Err(SignerError::SigningFailed(ref msg)) if msg.contains("timed out") => {
                NonSlashableClass::TimedOut
            }
            Err(SignerError::KeyNotFound(_)) => NonSlashableClass::KeyNotFound,
            Err(SignerError::SigningFailed(_)) => NonSlashableClass::Backend,
            other => panic!("unexpected service non-slashable outcome: {other:?}"),
        }
    }

    struct RemoteFailSigner;

    #[async_trait]
    impl Signer for RemoteFailSigner {
        async fn sign(
            &self,
            _signing_root: &Root,
            _pubkey: &[u8; 48],
        ) -> Result<Signature, crypto::SigningError> {
            Err(crypto::SigningError::RemoteSignerError("connection reset mid-response".into()))
        }

        fn public_keys(&self) -> Vec<[u8; 48]> {
            vec![]
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_nonslashable_path_behaves_identically_through_both_entry_points() {
        let schedule = create_test_fork_schedule();
        let gvr = [0xaa; 32];
        let beacon_block_root = [0x11; 32];
        let slot = 100;

        // success
        {
            let secret_key = SecretKey::generate();
            let pubkey = secret_key.public_key();
            let mut km = KeyManager::new();
            km.insert(secret_key);
            let backend: Arc<dyn Signer> = Arc::new(LocalSigner::new(km));
            let db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
            let gate = SigningGate::new_with_raw_signer(
                Arc::clone(&db),
                always_enabled(),
                Arc::clone(&backend),
                Arc::new(ValidatorLockMap::new()),
                Duration::from_secs(4),
                SignerMetrics::for_test(),
            );
            let service = SignerService::for_test(create_empty_composite_signer(), db)
                .with_enablement(always_enabled())
                .with_sign_backend(backend);

            let gate_class = classify_gate_nonslashable(
                gate.sign_sync_committee_message(&pubkey, [0xde; 32]).await,
            );
            let svc_class = classify_service_nonslashable(
                service
                    .sign_sync_committee_message(&beacon_block_root, slot, &pubkey, &schedule, &gvr)
                    .await,
            );
            assert_eq!(gate_class, NonSlashableClass::Success);
            assert_eq!(svc_class, gate_class, "success class must match through both entry points");
        }

        // timeout
        {
            let secret_key = SecretKey::generate();
            let pubkey = secret_key.public_key();
            let mut km = KeyManager::new();
            km.insert(secret_key);
            let slow: Arc<dyn Signer> = Arc::new(SlowSigner {
                inner: LocalSigner::new(km),
                sleep: Duration::from_millis(400),
            });
            let db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
            let gate = SigningGate::new_with_raw_signer(
                Arc::clone(&db),
                always_enabled(),
                Arc::clone(&slow),
                Arc::new(ValidatorLockMap::new()),
                Duration::from_millis(50),
                SignerMetrics::for_test(),
            );
            let service = SignerService::for_test(create_empty_composite_signer(), db)
                .with_enablement(always_enabled())
                .with_sign_timeout(Duration::from_millis(50))
                .with_sign_backend(slow);

            let gate_class = classify_gate_nonslashable(
                gate.sign_sync_committee_message(&pubkey, [0xde; 32]).await,
            );
            let svc_class = classify_service_nonslashable(
                service
                    .sign_sync_committee_message(&beacon_block_root, slot, &pubkey, &schedule, &gvr)
                    .await,
            );
            assert_eq!(gate_class, NonSlashableClass::TimedOut);
            assert_eq!(svc_class, gate_class, "timeout class must match through both entry points");
        }

        // KeyNotFound
        {
            let pubkey = SecretKey::generate().public_key();
            let empty: Arc<dyn Signer> = Arc::new(LocalSigner::new(KeyManager::new()));
            let db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
            let gate = SigningGate::new_with_raw_signer(
                Arc::clone(&db),
                always_enabled(),
                Arc::clone(&empty),
                Arc::new(ValidatorLockMap::new()),
                Duration::from_secs(4),
                SignerMetrics::for_test(),
            );
            let service = SignerService::for_test(create_empty_composite_signer(), db)
                .with_enablement(always_enabled())
                .with_sign_backend(empty);

            let gate_class = classify_gate_nonslashable(
                gate.sign_sync_committee_message(&pubkey, [0xde; 32]).await,
            );
            let svc_class = classify_service_nonslashable(
                service
                    .sign_sync_committee_message(&beacon_block_root, slot, &pubkey, &schedule, &gvr)
                    .await,
            );
            assert_eq!(gate_class, NonSlashableClass::KeyNotFound);
            assert_eq!(
                svc_class, gate_class,
                "KeyNotFound class must match through both entry points"
            );
        }

        // generic backend error
        {
            let pubkey = SecretKey::generate().public_key();
            let failing: Arc<dyn Signer> = Arc::new(RemoteFailSigner);
            let db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
            let gate = SigningGate::new_with_raw_signer(
                Arc::clone(&db),
                always_enabled(),
                Arc::clone(&failing),
                Arc::new(ValidatorLockMap::new()),
                Duration::from_secs(4),
                SignerMetrics::for_test(),
            );
            let service = SignerService::for_test(create_empty_composite_signer(), db)
                .with_enablement(always_enabled())
                .with_sign_backend(failing);

            let gate_class = classify_gate_nonslashable(
                gate.sign_sync_committee_message(&pubkey, [0xde; 32]).await,
            );
            let svc_class = classify_service_nonslashable(
                service
                    .sign_sync_committee_message(&beacon_block_root, slot, &pubkey, &schedule, &gvr)
                    .await,
            );
            assert_eq!(gate_class, NonSlashableClass::Backend);
            assert_eq!(svc_class, gate_class, "backend class must match through both entry points");
        }
    }

    /// All non-slashable methods share the helper's error mapping
    /// (`BlockedByDoppelganger` and `KeyNotFound` parity tables).
    #[tokio::test]
    async fn test_each_nonslashable_method_delegates_to_helper() {
        let schedule = create_test_fork_schedule();
        let gvr = [0xaa; 32];
        // Arbitrary pubkey: enablement / KeyNotFound fire before signature verification.
        let pubkey = SecretKey::generate().public_key();
        let exit = VoluntaryExit { epoch: 10, validator_index: 1 };
        let agg = create_test_aggregate_and_proof(100);
        let electra_agg = create_test_electra_aggregate_and_proof(100);
        let reg = create_test_registration();
        let contribution = make_minimal_contribution_and_proof(100);

        // --- BlockedByDoppelganger: fail-closed default enablement ---
        {
            // Key material is irrelevant: the gate refuses before the BLS sign.
            let signer = create_test_composite_signer_with_key(SecretKey::generate());
            let db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
            let service = SignerService::for_test(signer, db); // no with_enablement

            let results = vec![
                ("randao", service.sign_randao_reveal(5, &pubkey, &schedule, &gvr).await),
                (
                    "sync_committee_message",
                    service
                        .sign_sync_committee_message(&[0x11; 32], 100, &pubkey, &schedule, &gvr)
                        .await,
                ),
                (
                    "selection_proof",
                    service.sign_selection_proof(100, &pubkey, &schedule, &gvr).await,
                ),
                (
                    "aggregate_and_proof",
                    service.sign_aggregate_and_proof(&agg, &pubkey, &schedule, &gvr).await,
                ),
                (
                    "electra_aggregate_and_proof",
                    service
                        .sign_electra_aggregate_and_proof(&electra_agg, &pubkey, &schedule, &gvr)
                        .await,
                ),
                (
                    "voluntary_exit",
                    service.sign_voluntary_exit(&exit, &pubkey, &schedule, &gvr).await,
                ),
                (
                    "builder_registration",
                    service.sign_builder_registration(&reg, &pubkey, [0; 4]).await,
                ),
                (
                    "sync_committee_selection_proof",
                    service
                        .sign_sync_committee_selection_proof(100, 0, &pubkey, &schedule, &gvr)
                        .await,
                ),
                (
                    "contribution_and_proof",
                    service
                        .sign_contribution_and_proof(&contribution, &pubkey, &schedule, &gvr)
                        .await,
                ),
                (
                    "payload_attestation",
                    service
                        .sign_payload_attestation(&gloas_ptc_fixture(), &pubkey, &schedule, &gvr)
                        .await,
                ),
                (
                    "proposer_preferences",
                    service
                        .sign_proposer_preferences(&gloas_prefs_fixture(), &pubkey, &schedule, &gvr)
                        .await,
                ),
                (
                    "execution_payload_envelope",
                    service
                        .sign_execution_payload_envelope_root(
                            &[0x42; 32],
                            1,
                            &pubkey,
                            &schedule,
                            &gvr,
                        )
                        .await,
                ),
                (
                    "aggregate_and_proof_root",
                    service
                        .sign_aggregate_and_proof_root(&[0x33; 32], 100, &pubkey, &schedule, &gvr)
                        .await,
                ),
            ];

            for (name, result) in results {
                assert!(
                    matches!(result, Err(SignerError::BlockedByDoppelganger)),
                    "{name}: expected BlockedByDoppelganger, got: {result:?}"
                );
            }
        }

        // --- KeyNotFound: always_enabled + empty composite ---
        {
            let empty = create_empty_composite_signer();
            let db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
            let service = SignerService::for_test(empty, db).with_enablement(always_enabled());
            let unknown = SecretKey::generate().public_key();

            let results = vec![
                ("randao", service.sign_randao_reveal(5, &unknown, &schedule, &gvr).await),
                (
                    "sync_committee_message",
                    service
                        .sign_sync_committee_message(&[0x11; 32], 100, &unknown, &schedule, &gvr)
                        .await,
                ),
                (
                    "selection_proof",
                    service.sign_selection_proof(100, &unknown, &schedule, &gvr).await,
                ),
                (
                    "aggregate_and_proof",
                    service.sign_aggregate_and_proof(&agg, &unknown, &schedule, &gvr).await,
                ),
                (
                    "electra_aggregate_and_proof",
                    service
                        .sign_electra_aggregate_and_proof(&electra_agg, &unknown, &schedule, &gvr)
                        .await,
                ),
                (
                    "voluntary_exit",
                    service.sign_voluntary_exit(&exit, &unknown, &schedule, &gvr).await,
                ),
                (
                    "builder_registration",
                    service.sign_builder_registration(&reg, &unknown, [0; 4]).await,
                ),
                (
                    "sync_committee_selection_proof",
                    service
                        .sign_sync_committee_selection_proof(100, 0, &unknown, &schedule, &gvr)
                        .await,
                ),
                (
                    "contribution_and_proof",
                    service
                        .sign_contribution_and_proof(&contribution, &unknown, &schedule, &gvr)
                        .await,
                ),
                (
                    "payload_attestation",
                    service
                        .sign_payload_attestation(&gloas_ptc_fixture(), &unknown, &schedule, &gvr)
                        .await,
                ),
                (
                    "proposer_preferences",
                    service
                        .sign_proposer_preferences(
                            &gloas_prefs_fixture(),
                            &unknown,
                            &schedule,
                            &gvr,
                        )
                        .await,
                ),
                (
                    "execution_payload_envelope",
                    service
                        .sign_execution_payload_envelope_root(
                            &[0x42; 32],
                            1,
                            &unknown,
                            &schedule,
                            &gvr,
                        )
                        .await,
                ),
                (
                    "aggregate_and_proof_root",
                    service
                        .sign_aggregate_and_proof_root(&[0x33; 32], 100, &unknown, &schedule, &gvr)
                        .await,
                ),
            ];

            for (name, result) in results {
                assert!(
                    matches!(result, Err(SignerError::KeyNotFound(_))),
                    "{name}: expected KeyNotFound, got: {result:?}"
                );
            }
        }
    }

    fn make_minimal_contribution_and_proof(slot: Slot) -> ContributionAndProof {
        ContributionAndProof {
            aggregator_index: 42,
            contribution: eth_types::SyncCommitteeContribution {
                slot,
                beacon_block_root: [0x11; 32],
                subcommittee_index: 2,
                aggregation_bits: vec![0xff; 16],
                signature: vec![0xbb; 96],
            },
            selection_proof: vec![0xcc; 96],
        }
    }

    // -------------------------------------------------------------------------
    // RF4-06: SignerService on shared sign_slashable core (fail-closed remote)
    // -------------------------------------------------------------------------

    /// Signer that sleeps on every call — models a late remote completion.
    fn make_slow_backend(secret_key: SecretKey, sleep: Duration) -> Arc<dyn Signer> {
        let mut km = KeyManager::new();
        km.insert(secret_key);
        Arc::new(SlowSigner { inner: LocalSigner::new(km), sleep })
    }

    /// Register pubkey as a raw HTTP-remote in the composite (no live dial) so
    /// `backend_kind == Remote` for policy tests. It has no typed view, so the
    /// `with_sign_backend` override of the test signs for it.
    fn register_http_remote_marker(composite: &CompositeSigner, pk: [u8; 48]) {
        let remote = remote_signer_client::RemoteSigner::new_for_tests(
            remote_signer_client::RemoteSignerConfig::new("https://127.0.0.1:1"),
            vec![pk],
        );
        composite.add_raw_remote_key(pk, Arc::new(remote));
    }

    /// Times out once, then signs promptly (same-root retry after retain).
    struct TimeoutOnceSigner {
        inner: LocalSigner,
        calls: std::sync::atomic::AtomicU64,
        first_sleep: Duration,
    }

    #[async_trait]
    impl Signer for TimeoutOnceSigner {
        async fn sign(
            &self,
            signing_root: &Root,
            pubkey: &[u8; 48],
        ) -> Result<Signature, crypto::SigningError> {
            let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                tokio::time::sleep(self.first_sleep).await;
            }
            self.inner.sign(signing_root, pubkey).await
        }

        fn public_keys(&self) -> Vec<[u8; 48]> {
            self.inner.public_keys()
        }
    }

    /// Remote mock that always returns a transport-style error after a tiny delay
    /// (S2: ambiguous remote non-timeout failure).
    struct FailingRemoteSigner {
        pubkeys: Vec<[u8; 48]>,
    }

    #[async_trait]
    impl Signer for FailingRemoteSigner {
        async fn sign(
            &self,
            _signing_root: &Root,
            _pubkey: &[u8; 48],
        ) -> Result<Signature, crypto::SigningError> {
            Err(crypto::SigningError::RemoteSignerError(
                "connection reset after remote may have signed".into(),
            ))
        }

        fn public_keys(&self) -> Vec<[u8; 48]> {
            self.pubkeys.clone()
        }
    }

    /// Phase-gate late-completion test: **`BackendKind::Remote`** pubkey times out
    /// (retain), then a **conflicting** sign for the same target epoch is blocked.
    ///
    /// Must fail if `DiscardStagedRow` is ever used for a remote pubkey (MAJOR-1).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_remote_backend_timeout_then_late_completion_blocks_conflicting_sign() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let pk = pubkey.to_bytes();
        // HTTP remote registry entry → BackendKind::Remote → RetainStagedRow.
        let composite = create_empty_composite_signer();
        register_http_remote_marker(&composite, pk);
        let slow = make_slow_backend(secret_key, Duration::from_millis(400));
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(composite, Arc::clone(&slashing_db))
            .with_enablement(always_enabled())
            .with_sign_timeout(Duration::from_millis(50))
            .with_sign_backend(slow);

        assert_eq!(
            service.backend_kind(&pubkey),
            BackendKind::Remote,
            "phase-gate must pin BackendKind::Remote (not only Unknown)"
        );
        assert_eq!(
            service.timeout_policy_for(&pubkey),
            TimeoutPolicy::RetainStagedRow,
            "Remote must map to RetainStagedRow"
        );

        let schedule = create_test_fork_schedule_for_attestation();
        let gvr = [0xaa; 32];
        let first = create_test_attestation_data(10, 11);

        let err = service
            .sign_attestation(&first, &pubkey, &schedule, &gvr)
            .await
            .expect_err("first sign must time out");
        assert!(
            matches!(err, SignerError::SigningFailed(ref m) if m.contains("timed out")),
            "expected timed out SigningFailed, got {err:?}"
        );

        // Conflicting attestation: same target epoch, different source → double-vote.
        let conflict = create_test_attestation_data(9, 11);
        let blocked = service
            .sign_attestation(&conflict, &pubkey, &schedule, &gvr)
            .await
            .expect_err("conflicting sign after retain-timeout must be blocked");
        assert!(
            matches!(blocked, SignerError::SlashingBlocked(_)),
            "late-completion retain must block conflicting retry, got {blocked:?}"
        );

        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let rows = slashing_db.get_attestations(&pubkey_hex).expect("get attestations");
        assert_eq!(rows.len(), 1, "retain-on-timeout must leave one committed row");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_remote_backend_timeout_retains_staged_row() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let composite = create_empty_composite_signer();
        register_http_remote_marker(&composite, pubkey.to_bytes());
        let slow = make_slow_backend(secret_key, Duration::from_millis(400));
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(composite, Arc::clone(&slashing_db))
            .with_enablement(always_enabled())
            .with_sign_timeout(Duration::from_millis(50))
            .with_sign_backend(slow);
        assert_eq!(service.backend_kind(&pubkey), BackendKind::Remote);

        let schedule = create_test_fork_schedule();
        let gvr = [0xaa; 32];
        let block_root = [0xbb; 32];
        let err = service
            .sign_block(&block_root, 42, &pubkey, &schedule, &gvr)
            .await
            .expect_err("must time out");
        assert!(matches!(err, SignerError::SigningFailed(ref m) if m.contains("timed out")));

        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let blocks = slashing_db.get_blocks(&pubkey_hex).expect("get blocks");
        assert_eq!(blocks.len(), 1, "remote/unknown timeout must retain staged block row");
        assert_eq!(blocks[0].slot, 42);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_local_backend_timeout_discards_staged_row() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        // Local key on composite → InProcess → DiscardStagedRow.
        // Sleep-then-delegate avoids a second secret-key material copy (clippy disallows
        // SecretKey::to_bytes outside crypto).
        let composite = create_test_composite_signer_with_key(secret_key);
        struct SlowDelegatingSigner {
            inner: Arc<dyn Signer>,
            sleep: Duration,
        }
        #[async_trait]
        impl Signer for SlowDelegatingSigner {
            async fn sign(
                &self,
                signing_root: &Root,
                pubkey: &[u8; 48],
            ) -> Result<Signature, crypto::SigningError> {
                tokio::time::sleep(self.sleep).await;
                self.inner.sign(signing_root, pubkey).await
            }
            fn public_keys(&self) -> Vec<[u8; 48]> {
                self.inner.public_keys()
            }
        }
        let slow: Arc<dyn Signer> = Arc::new(SlowDelegatingSigner {
            inner: Arc::clone(&composite) as Arc<dyn Signer>,
            sleep: Duration::from_millis(400),
        });
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(composite, Arc::clone(&slashing_db))
            .with_enablement(always_enabled())
            .with_sign_timeout(Duration::from_millis(50))
            .with_sign_backend(slow);

        assert_eq!(service.backend_kind(&pubkey), BackendKind::InProcess);

        let schedule = create_test_fork_schedule();
        let gvr = [0xaa; 32];
        let err = service
            .sign_block(&[0xcc; 32], 7, &pubkey, &schedule, &gvr)
            .await
            .expect_err("must time out");
        assert!(matches!(err, SignerError::SigningFailed(ref m) if m.contains("timed out")));

        let pubkey_hex = hex::encode(pubkey.to_bytes());
        let blocks = slashing_db.get_blocks(&pubkey_hex).expect("get blocks");
        assert!(blocks.is_empty(), "in-process timeout must discard staged row; found {blocks:?}");
    }

    #[test]
    fn test_unknown_backend_kind_defaults_to_retain() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let composite = create_empty_composite_signer();
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service =
            SignerService::for_test(composite, slashing_db).with_enablement(always_enabled());

        assert_eq!(service.backend_kind(&pubkey), BackendKind::Unknown);
        assert_eq!(
            service.timeout_policy_for(&pubkey),
            TimeoutPolicy::RetainStagedRow,
            "Unknown must map to RetainStagedRow (fail-closed)"
        );
    }

    /// MAJOR-2: `LocalRejected` (gRPC raw-root / no remote I/O) must discard under
    /// Retain policy — never burn slot history for an unambiguous local reject.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_local_rejected_discards_under_remote_retain_policy() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let pk = pubkey.to_bytes();

        struct LocalRejectSigner;
        #[async_trait]
        impl Signer for LocalRejectSigner {
            async fn sign(
                &self,
                _signing_root: &Root,
                _pubkey: &[u8; 48],
            ) -> Result<Signature, crypto::SigningError> {
                Err(crypto::SigningError::LocalRejected(
                    "raw-root signing is not supported for gRPC remote signers; use TypedSigner"
                        .into(),
                ))
            }
            fn public_keys(&self) -> Vec<[u8; 48]> {
                vec![]
            }
        }

        // Remote registry → Retain on ambiguous errors; LocalRejected must still discard.
        let composite = create_empty_composite_signer();
        register_http_remote_marker(&composite, pk);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(composite, Arc::clone(&slashing_db))
            .with_enablement(always_enabled())
            .with_sign_backend(Arc::new(LocalRejectSigner));

        assert_eq!(service.backend_kind(&pubkey), BackendKind::Remote);
        assert_eq!(service.timeout_policy_for(&pubkey), TimeoutPolicy::RetainStagedRow);

        let schedule = create_test_fork_schedule();
        let gvr = [0xaa; 32];
        let err = service
            .sign_block(&[0xee; 32], 77, &pubkey, &schedule, &gvr)
            .await
            .expect_err("LocalRejected must fail the sign");
        assert!(
            matches!(err, SignerError::SigningFailed(_)),
            "expected SigningFailed from LocalRejected, got {err:?}"
        );

        let pubkey_hex = hex::encode(pk);
        let blocks = slashing_db.get_blocks(&pubkey_hex).expect("get blocks");
        assert!(
            blocks.is_empty(),
            "LocalRejected must discard staged row (no remote contact); found {blocks:?}"
        );
    }

    /// SEC-1: concurrent remote import while a local-classified sign is in flight
    /// must upgrade Discard → Retain before backend contact (fail-closed).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_policy_upgrades_to_retain_when_remote_appears_before_sign() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let pk = pubkey.to_bytes();
        // Start as local-only (would be Discard) but inject remote during first policy resolve.
        let composite = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));

        // Backend that always times out so we can observe retain vs discard.
        struct AlwaysTimeout;
        #[async_trait]
        impl Signer for AlwaysTimeout {
            async fn sign(
                &self,
                _signing_root: &Root,
                _pubkey: &[u8; 48],
            ) -> Result<Signature, crypto::SigningError> {
                tokio::time::sleep(Duration::from_millis(400)).await;
                Err(crypto::SigningError::RemoteSignerError("unreachable".into()))
            }
            fn public_keys(&self) -> Vec<[u8; 48]> {
                vec![]
            }
        }

        assert_eq!(
            SignerService::for_test(Arc::clone(&composite), Arc::clone(&slashing_db))
                .backend_kind(&pubkey),
            BackendKind::InProcess
        );

        // Register remote *before* sign so under-lock resolve sees Remote → Retain.
        // (Models keymanager import that lands before stage; full concurrent race
        // is covered by pre-sign recheck using the same resolver Arc.)
        register_http_remote_marker(&composite, pk);
        assert_eq!(
            SignerService::for_test(Arc::clone(&composite), Arc::clone(&slashing_db))
                .backend_kind(&pubkey),
            BackendKind::Unknown, // local + remote → fail-closed Unknown
        );

        let service = SignerService::for_test(Arc::clone(&composite), Arc::clone(&slashing_db))
            .with_enablement(always_enabled())
            .with_sign_timeout(Duration::from_millis(50))
            .with_sign_backend(Arc::new(AlwaysTimeout));

        let schedule = create_test_fork_schedule();
        let gvr = [0xaa; 32];
        let err = service
            .sign_block(&[0xab; 32], 88, &pubkey, &schedule, &gvr)
            .await
            .expect_err("must time out");
        assert!(matches!(err, SignerError::SigningFailed(ref m) if m.contains("timed out")));

        let pubkey_hex = hex::encode(pk);
        let blocks = slashing_db.get_blocks(&pubkey_hex).expect("get blocks");
        assert_eq!(
            blocks.len(),
            1,
            "dual local+remote after import must retain on timeout; found {blocks:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_same_root_retry_after_timeout_permitted() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let mut km = KeyManager::new();
        km.insert(secret_key);
        let once: Arc<dyn Signer> = Arc::new(TimeoutOnceSigner {
            inner: LocalSigner::new(km),
            calls: std::sync::atomic::AtomicU64::new(0),
            first_sleep: Duration::from_millis(400),
        });
        // Unknown → retain so first timeout commits the root; second same-root re-signs.
        let composite = create_empty_composite_signer();
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(composite, slashing_db)
            .with_enablement(always_enabled())
            .with_sign_timeout(Duration::from_millis(50))
            .with_sign_backend(once);

        let schedule = create_test_fork_schedule_for_attestation();
        let gvr = [0xaa; 32];
        let data = create_test_attestation_data(20, 21);

        let first = service.sign_attestation(&data, &pubkey, &schedule, &gvr).await;
        assert!(
            matches!(first, Err(SignerError::SigningFailed(ref m)) if m.contains("timed out")),
            "first call must time out: {first:?}"
        );

        // EIP-3076 same-root re-sign after retain-commit is permitted.
        let second = service.sign_attestation(&data, &pubkey, &schedule, &gvr).await;
        assert!(second.is_ok(), "same-root retry after retain-timeout must succeed: {second:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_different_root_retry_after_timeout_blocked() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let composite = create_empty_composite_signer();
        let once: Arc<dyn Signer> = {
            let mut km = KeyManager::new();
            km.insert(secret_key);
            Arc::new(TimeoutOnceSigner {
                inner: LocalSigner::new(km),
                calls: std::sync::atomic::AtomicU64::new(0),
                first_sleep: Duration::from_millis(400),
            })
        };
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(composite, slashing_db)
            .with_enablement(always_enabled())
            .with_sign_timeout(Duration::from_millis(50))
            .with_sign_backend(once);

        let schedule = create_test_fork_schedule();
        let gvr = [0xaa; 32];
        let first_root = [0x11; 32];
        let err = service
            .sign_block(&first_root, 100, &pubkey, &schedule, &gvr)
            .await
            .expect_err("must time out");
        assert!(matches!(err, SignerError::SigningFailed(ref m) if m.contains("timed out")));

        let other_root = [0x22; 32];
        let blocked = service
            .sign_block(&other_root, 100, &pubkey, &schedule, &gvr)
            .await
            .expect_err("different root same slot must be blocked after retain");
        assert!(
            matches!(blocked, SignerError::SlashingBlocked(_)),
            "expected SlashingBlocked, got {blocked:?}"
        );
    }

    /// Ambiguous remote non-timeout error under retain must commit the staged row (S2).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_remote_ambiguous_error_retains_staged_row() {
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let pk_bytes = pubkey.to_bytes();
        let composite = create_empty_composite_signer();
        register_http_remote_marker(&composite, pk_bytes);
        let failing: Arc<dyn Signer> = Arc::new(FailingRemoteSigner { pubkeys: vec![pk_bytes] });
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service = SignerService::for_test(composite, Arc::clone(&slashing_db))
            .with_enablement(always_enabled())
            .with_sign_backend(failing);
        assert_eq!(service.backend_kind(&pubkey), BackendKind::Remote);

        let schedule = create_test_fork_schedule();
        let gvr = [0xaa; 32];
        let err = service
            .sign_block(&[0xdd; 32], 55, &pubkey, &schedule, &gvr)
            .await
            .expect_err("remote error must fail the sign");
        assert!(
            matches!(err, SignerError::SigningFailed(_)),
            "expected SigningFailed, got {err:?}"
        );

        let pubkey_hex = hex::encode(pk_bytes);
        let blocks = slashing_db.get_blocks(&pubkey_hex).expect("get blocks");
        assert_eq!(
            blocks.len(),
            1,
            "Retain policy must commit on ambiguous remote error; found {blocks:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_all_signer_metrics_still_recorded_after_core_delegation() {
        use crate::metrics::{attestation_sign_status, slashing_result, tx_hold_kind};

        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
        let service =
            SignerService::for_test(signer, slashing_db).with_enablement(always_enabled());

        let schedule = create_test_fork_schedule_for_attestation();
        let gvr = [0xaa; 32];
        let data = create_test_attestation_data(30, 31);
        service
            .sign_attestation(&data, &pubkey, &schedule, &gvr)
            .await
            .expect("first attestation must succeed");

        // Double-vote conflict to exercise the blocked path.
        let conflict = create_test_attestation_data(29, 31);
        let blocked = service.sign_attestation(&conflict, &pubkey, &schedule, &gvr).await;
        assert!(matches!(blocked, Err(SignerError::SlashingBlocked(_))));

        let metrics = service.metrics();
        let checks = |result| metrics.slashing_protection_checks.with_label_values(&[result]).get();
        assert_eq!((checks(slashing_result::SAFE), checks(slashing_result::BLOCKED)), (1, 1));
        let signs = |status| metrics.attestation_signs.with_label_values(&[status]).get();
        assert_eq!(
            (signs(attestation_sign_status::SUCCESS), signs(attestation_sign_status::BLOCKED)),
            (1, 1)
        );
        let kind = [tx_hold_kind::ATTESTATION];
        let holds = metrics.slashing_tx_hold_duration_ms.with_label_values(&kind);
        assert_eq!(holds.get_sample_count(), 2, "the tx hold covers the safe and the blocked sign");
        let reserves = metrics.reserve_tx_hold_duration_ms.with_label_values(&kind);
        assert_eq!(reserves.get_sample_count(), 1, "only the safe sign reserved a row");
        let durations = metrics.signing_duration_seconds.with_label_values(&[] as &[&str]);
        assert_eq!(durations.get_sample_count(), 1, "only the safe sign completed");
    }

    /// Two services in one process: a sign moves only the registry of its own
    /// service.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_a_service_reports_only_on_its_own_registry() {
        let (own, other) = (common_metrics::Registry::new(), common_metrics::Registry::new());
        let secret_key = SecretKey::generate();
        let pubkey = secret_key.public_key();
        let signer = create_test_composite_signer_with_key(secret_key);
        let service = |registry| {
            let db = Arc::new(SlashingDb::open_in_memory().expect("open db"));
            let metrics = SignerMetrics::register(registry).expect("register");
            SignerService::new(Arc::clone(&signer), db, metrics).with_enablement(always_enabled())
        };
        let (_idle, signing) = (service(&other), service(&own));
        let (own_before, other_before) = (own.encode().unwrap(), other.encode().unwrap());
        assert_eq!(own_before, other_before, "both registries start with the same zero children");

        let schedule = create_test_fork_schedule_for_attestation();
        let data = create_test_attestation_data(30, 31);
        signing.sign_attestation(&data, &pubkey, &schedule, &[0xaa; 32]).await.expect("sign");

        let own_after = own.encode().unwrap();
        assert!(own_after.contains("rvc_signer_attestation_signs_total{status=\"success\"} 1\n"));
        assert_eq!(other.encode().unwrap(), other_before);
    }
}
