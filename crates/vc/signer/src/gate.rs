//! `SigningGate` — the central signing seam for validator operations.
//!
//! Composes slashing protection, doppelganger detection, BLS signing, and
//! per-validator serialization into a single, defense-in-depth gate.
//!
//! # Slashable-signing flow
//!
//! For each slashable operation (`sign_block`, `sign_attestation`):
//!
//! 1. Entry `gate_decision`: doppelganger, then beacon admission. On `Err`
//!    ([`SigningGateError::BlockedByDoppelganger`] or
//!    [`SigningGateError::BeaconAdmissionRevoked`]) return it before the lock.
//! 2. Delegate to [`crate::core::sign_slashable`] with
//!    [`TimeoutPolicy::DiscardStagedRow`] (in-process / gate backends):
//!    - acquire the per-pubkey async lock;
//!    - check doppelganger, then admission, again under the lock (after the
//!      lock wait, before any reservation);
//!    - `spawn_blocking`: reserve, check doppelganger detection, then
//!      admission, once more (the last check before BLS), then sign (with
//!      timeout) → reconcile. A detection refusal there keeps the row. An
//!      admission refusal there deletes the row this call inserted; if that
//!      delete fails, the row is kept. A row from an earlier sign is never
//!      deleted. When BLS returns a signature, read the detection latch
//!      again: a detection during the BLS call drops the signature and keeps
//!      the row;
//!    - record the standard RVC slashable metric families via
//!      [`crate::core::StandardSlashableHooks`].
//!
//! The gate's timeout policy is discard-on-timeout, which is sound for the
//! **in-process** BLS backends. [`SigningGate::for_remote_duty`] retains the row. Dropping the
//! timed-out client future does **not** prove “no signature” for an arbitrary
//! remote-capable `dyn Signer` — do not place remote backends behind
//! `DiscardStagedRow`. Remote fail-closed retain is RF4-06
//! (`SignerService` + `RetainStagedRow` / backend-kind mapping).
//!
//! # Non-slashable signing flow
//!
//! For each non-slashable operation (`sign_sync_committee_message`,
//! `sign_aggregate_and_proof`, `sign_payload_attestation`,
//! `sign_proposer_preferences`, `sign_builder_request_auth`,
//! `sign_execution_payload_envelope`, `sign_contribution_and_proof`,
//! `sign_selection_proof`, `sign_sync_committee_selection_proof`,
//! `sign_randao_reveal`, `sign_voluntary_exit`,
//! `sign_builder_registration`):
//!
//! 1. Entry `gate_decision` (doppelganger, then beacon admission); on `Err`,
//!    return that error immediately. For these duties it is the last
//!    admission check before BLS.
//! 2. Delegate to [`crate::core::sign_nonslashable_core`] (same duration as slashable),
//!    which re-checks doppelganger only, then signs. When the backend returns
//!    a signature, the core reads the doppelganger detection latch again. A
//!    detection that latched during the backend call drops the signature
//!    ([`SigningGateError::BlockedByDoppelganger`]). No slashing-DB staging or
//!    committing occurs — these operations are not slashable by the Ethereum
//!    consensus spec.
//!
//! The gate has no method for `SigningDuty::ElectraAggregateAndProof` or
//! `SigningDuty::AggregateAndProofRoot`; only [`crate::SignerService`] signs
//! those duties.
//!
//! Because non-slashable signs carry no `!Send` staging guard, they are plain
//! `async` with a direct `.await` on the signer — no `spawn_blocking` needed.
//!
//! **SS-2 / SS-3 (aggregate-and-proof):** `sign_aggregate_and_proof` is
//! deliberately non-slashable. The inner attestation is slashable and must
//! already have been committed via `sign_attestation`; re-staging the aggregate
//! would double-stage and mis-attribute epochs/roots. See the method docs.
//!
//! # Gate decision and fail-closed default
//!
//! `gate_decision` is the entry check of every gate method, slashable and
//! non-slashable. It returns `Result<(), SigningGateError>`: doppelganger
//! first (`signing_allowed`, [`SigningGateError::BlockedByDoppelganger`]),
//! then the caller task's beacon admission for the duty
//! ([`SigningGateError::BeaconAdmissionRevoked`]; a missing scope refuses in
//! every build without the `test-utils` feature, and `VoluntaryExit` needs no
//! admission). For unknown pubkeys the `SigningEnablement` implementation
//! (e.g. `ForwardWindowMachine`) returns `false`, matching the fail-closed default
//! `<bool as FailClosedDefault>::default_when_unknown()` = `false`.
//!
//! The admission boundary is the last check before BLS: after the slashing
//! reservation for `sign_block` / `sign_attestation`, and `gate_decision`
//! itself for the non-slashable methods. It is not atomic with the backend
//! call: a BLS call already started finishes or hits the sign timeout.
//!
//! # Cancellation safety and the sign-span lock
//!
//! [`crate::core::sign_slashable`] acquires the per-pubkey `OwnedMutexGuard` and moves it into
//! `tokio::task::spawn_blocking`.  The acquire is `core.rs:1077` (`req.locks.lock`); the closure
//! that keeps the guard (`let _guard = guard`) is `core.rs:1126`.  That blocking task owns the
//! guard for the whole reserve → sign → reconcile body.  Dropping the caller future while it
//! waits on `spawn_blocking(...).await` leaves the guard on the blocking task until the body
//! returns, so the same pubkey stays serialized for the in-flight sign.
//!
//! `reserve_block` / `reserve_attestation` COMMIT the history row and release the SQLite
//! connection mutex before the BLS call (`SlashingDb::reserve_block` in
//! `crates/vc/slashing/src/stage.rs`; production order is
//! [`crate::SlashableSignSession::reserve_then_sign`]: `reserve()`, then the BLS
//! `signer.sign` call).  From that COMMIT until the blocking body returns, the
//! per-pubkey lock is the sign-span serializer.  A wedged signer blocks only that pubkey, inside
//! `tokio::time::timeout`.
//!
//! # Signer timeout
//!
//! The BLS call is bounded by `sign_timeout` (default [`DEFAULT_SIGN_TIMEOUT`], 4 seconds) inside
//! `reserve_then_sign`.  Expiry returns `Err(SigningFailed("signer timed out"))`.  The reserved
//! row is already committed, so the outcome follows [`TimeoutPolicy`]:
//!
//! - [`TimeoutPolicy::DiscardStagedRow`] — this gate, for in-process backends.  Reconcile the row
//!   with `reconcile_unsigned`.  A failed delete retains the row.
//! - [`TimeoutPolicy::RetainStagedRow`] — remote-capable backends (`SignerService` maps
//!   `BackendKind::Remote` and `Unknown` here, and [`SigningGate::for_remote_duty`] uses it).
//!   Leave the committed row in place.
//!
//! Configure the bound with `with_sign_timeout`.

use std::sync::Arc;
use std::time::Duration;

use crypto::{CompositeSigner, PublicKey, Signer};
use doppelganger::{SigningDuty, SigningEnablement};
use eth_types::Root;
use observability::logging::TruncatedPubkey;
use slashing::SlashingDb;
use tracing::{error, warn};

use crate::core::{
    sign_nonslashable_core, sign_slashable, NonSlashableFailure, SignSlashableRequest,
    SlashableKind, StandardSlashableHooks, TimeoutPolicy, TimeoutPolicySource,
    DEFAULT_SIGN_TIMEOUT,
};
use crate::error::SigningGateError;
use crate::fail_closed::FailClosedDefault;
use crate::locks::ValidatorLockMap;
use crate::metrics::SignerMetrics;

/// Audit CN used in `PubkeyScopedDb` when no caller-supplied CN is available.
///
/// Slashable handlers pass the real mTLS client CN via the `client_cn` parameter
/// of `sign_block` / `sign_attestation`; this constant is the fallback for any
/// call site that does not have an mTLS context (e.g. crate-internal callers and
/// integration tests).
pub const AUDIT_CN_DEFAULT: &str = "signing-gate";

/// Central signing gate with slashing protection and doppelganger detection.
///
/// # Signature contract
///
/// `sign_block` / `sign_attestation` receive a **pre-computed** `signing_root`
/// and `gvr` from the caller (the v2 handler computes domain + signing root
/// before calling the gate).  The gate stages `pubkey / slot|epochs /
/// signing_root_hex` in the slashing DB, then signs `signing_root` via the
/// BLS backend.
///
/// Non-slashable methods receive a **pre-computed** `signing_root`; they
/// gate-check the pubkey and call the BLS backend directly — no slashing DB.
pub struct SigningGate {
    slashing_db: Arc<SlashingDb>,
    enablement: Arc<dyn SigningEnablement>,
    /// BLS signing backend.  Stored as `Arc<dyn Signer>` so tests can inject
    /// a slow/failing backend without changing production APIs.
    signer: Arc<dyn Signer>,
    locks: Arc<ValidatorLockMap>,
    /// Maximum wall-clock duration allowed for a single BLS sign call.
    ///
    /// Expiry is handled by the slashable core's [`TimeoutPolicy`].  This gate
    /// passes [`TimeoutPolicy::DiscardStagedRow`], which reconciles the
    /// already-committed reservation, and returns
    /// `Err(SigningFailed("signer timed out"))`.  Defaults to 4 seconds.
    sign_timeout: Duration,
    timeout_policy: TimeoutPolicy,
    metrics: Arc<SignerMetrics>,
}

impl SigningGate {
    /// Construct a new `SigningGate` with the default 4-second sign timeout.
    ///
    /// The gate reports on `metrics` only.
    pub fn new(
        slashing_db: Arc<SlashingDb>,
        enablement: Arc<dyn SigningEnablement>,
        signer: Arc<CompositeSigner>,
        locks: Arc<ValidatorLockMap>,
        metrics: SignerMetrics,
    ) -> Self {
        Self {
            slashing_db,
            enablement,
            signer: signer as Arc<dyn Signer>,
            locks,
            sign_timeout: DEFAULT_SIGN_TIMEOUT,
            timeout_policy: TimeoutPolicy::DiscardStagedRow,
            metrics: Arc::new(metrics),
        }
    }

    /// The metric handles that this gate reports on.
    pub fn metrics(&self) -> &SignerMetrics {
        &self.metrics
    }

    /// Override the per-sign timeout (builder style).
    ///
    /// Issue 2.10 wiring uses this to pass the operator-configured timeout.
    pub fn with_sign_timeout(mut self, timeout: Duration) -> Self {
        self.sign_timeout = timeout;
        self
    }

    /// Refuse a duty for another chain than the one of the slashing database.
    pub fn check_chain(&self, gvr: &Root) -> Result<(), SigningGateError> {
        self.slashing_db.check_chain(gvr).map_err(SigningGateError::SlashingBlocked)
    }

    /// Constructor accepting any `Signer` implementation.
    ///
    /// Intended primarily for integration tests that need to inject slow or
    /// failing backends (e.g. to exercise the sign timeout).  Production code
    /// should use `new()` which constrains the signer to `CompositeSigner`.
    pub fn new_with_raw_signer(
        slashing_db: Arc<SlashingDb>,
        enablement: Arc<dyn SigningEnablement>,
        signer: Arc<dyn Signer>,
        locks: Arc<ValidatorLockMap>,
        sign_timeout: Duration,
        metrics: SignerMetrics,
    ) -> Self {
        Self {
            slashing_db,
            enablement,
            signer,
            locks,
            sign_timeout,
            timeout_policy: TimeoutPolicy::DiscardStagedRow,
            metrics: Arc::new(metrics),
        }
    }

    /// This gate for one duty that `signer` sends to other machines.
    ///
    /// It shares the locks, the slashing database and the checks of `self`. A
    /// remote machine can have signed when the call times out or fails, so the
    /// reserved row stays ([`TimeoutPolicy::RetainStagedRow`]).
    pub fn for_remote_duty(&self, signer: Arc<dyn Signer>) -> Self {
        Self {
            slashing_db: Arc::clone(&self.slashing_db),
            enablement: Arc::clone(&self.enablement),
            signer,
            locks: Arc::clone(&self.locks),
            sign_timeout: self.sign_timeout,
            timeout_policy: TimeoutPolicy::RetainStagedRow,
            metrics: Arc::clone(&self.metrics),
        }
    }

    /// Entry check for `pubkey` and `duty`: doppelganger first, then beacon admission.
    ///
    /// Returns [`SigningGateError::BlockedByDoppelganger`] when the enablement
    /// denies the key, else [`SigningGateError::BeaconAdmissionRevoked`] when
    /// the caller's admission scope refuses `duty`.
    ///
    /// # Fail-closed default (PRD §6.3 — unknown → denied)
    ///
    /// For any pubkey that the `SigningEnablement` implementation does not
    /// recognise (e.g. an unregistered validator in `ForwardWindowMachine`),
    /// `is_signing_enabled` returns `false`.  This matches the explicit
    /// fail-closed default `<bool as FailClosedDefault>::default_when_unknown()` = `false`.
    ///
    /// The `debug_assert!` below makes this codification executable: in debug
    /// and test builds it fires if the `FailClosedDefault` contract is ever
    /// changed to a non-false value without updating the gate logic.
    ///
    /// This helper is the single entry check for BOTH slashable and
    /// non-slashable signing paths, ensuring the fail-closed semantics are
    /// applied uniformly.
    ///
    /// `signing_allowed` reads the process detection latch. After that latch
    /// is stored this returns `Err(BlockedByDoppelganger)` for every key,
    /// before admission is read. Slashable signs check doppelganger, then
    /// admission, again under the per-validator lock, and doppelganger
    /// detection, then admission, after the slashing-DB reservation. The last
    /// check before BLS (after the reservation for a slashable sign, this one
    /// for a non-slashable sign) is the admission boundary: it is not atomic
    /// with the backend call. A BLS call already started finishes or hits the
    /// sign timeout.
    fn gate_decision(&self, pubkey: &PublicKey, duty: SigningDuty) -> Result<(), SigningGateError> {
        let enabled = doppelganger::signing_allowed(self.enablement.as_ref(), pubkey, duty);
        // Codify PRD §6.3: when the enablement returns false (unknown or blocked),
        // the gate decision must equal the fail-closed default.  This assert fires
        // in debug/test builds if `FailClosedDefault::default_when_unknown()` is
        // ever changed to a non-false value without a corresponding gate update.
        debug_assert!(
            !<bool as FailClosedDefault>::default_when_unknown(),
            "FailClosedDefault::default_when_unknown() must remain false (PRD §6.3)"
        );
        if !enabled {
            return Err(SigningGateError::BlockedByDoppelganger);
        }
        if crate::beacon_admission_revoked(duty) {
            return Err(SigningGateError::BeaconAdmissionRevoked);
        }
        Ok(())
    }

    /// Sign a beacon block proposal.
    ///
    /// # Parameters
    ///
    /// - `pubkey`: The validator's BLS public key.
    /// - `slot`: The slot being proposed.
    /// - `signing_root`: The pre-computed signing root (caller applies domain).
    /// - `gvr`: Genesis validators root — passed to `PubkeyScopedDb` for the
    ///   M-6 GVR pinning check.
    /// - `client_cn`: mTLS client CN for the audit-log origin field.  Pass the CN
    ///   extracted by the gRPC handler, or `AUDIT_CN_DEFAULT` when no mTLS context
    ///   is available.
    ///
    /// # Returns
    ///
    /// On success: the raw BLS signature bytes (96 bytes).
    ///
    /// # Defense-in-depth
    ///
    /// 1. Outer `gate_decision` — fails closed with its error (unknown pubkey → denied).
    /// 2. [`sign_slashable`] with [`TimeoutPolicy::DiscardStagedRow`]: lock →
    ///    re-check enablement, then admission, under the lock → reserve →
    ///    check doppelganger detection, then admission → sign (timeout) →
    ///    reconcile.
    ///    On reserve error → `SlashingBlocked`. On reserve-time persist failure →
    ///    `CommitFailed` (nothing written; same-root retry safe). On timeout /
    ///    unambiguous no-signature with Discard → `reconcile_unsigned` (a failed
    ///    delete retains). See [`SigningGateError::SigningFailed`].
    ///    Records standard RVC slashable metrics.
    pub async fn sign_block(
        &self,
        pubkey: &PublicKey,
        slot: u64,
        signing_root: Root,
        gvr: Root,
        client_cn: &str,
    ) -> Result<Vec<u8>, SigningGateError> {
        let pubkey_hex = hex::encode(pubkey.to_bytes());

        // Entry check: enablement, then admission (no lock). Core re-checks both.
        self.gate_decision(pubkey, SigningDuty::Block).inspect_err(|e| {
            warn!(
                pubkey = %TruncatedPubkey::new(&pubkey_hex),
                slot,
                error = %e,
                "SigningGate: sign_block refused at entry"
            );
        })?;

        sign_slashable(SignSlashableRequest {
            locks: self.locks.as_ref(),
            pubkey,
            enablement: Arc::clone(&self.enablement),
            signer: Arc::clone(&self.signer),
            signing_root,
            sign_timeout: self.sign_timeout,
            policy: TimeoutPolicySource::Fixed(self.timeout_policy),
            hooks: Arc::new(StandardSlashableHooks::block(Arc::clone(&self.metrics))),
            metrics: Arc::clone(&self.metrics),
            op_name: "sign_block",
            slashing_db: Arc::clone(&self.slashing_db),
            client_cn: client_cn.to_string(),
            gvr,
            kind: SlashableKind::Block { slot },
            // Gate APIs take a precomputed root; fork is not on this surface.
            fork_name: None,
            #[cfg(any(test, feature = "test-utils"))]
            pre_reserve_barrier: None,
        })
        .await
    }

    /// Sign an attestation.
    ///
    /// # Parameters
    ///
    /// - `pubkey`: The validator's BLS public key.
    /// - `source_epoch`: The attestation source epoch (for slashing check).
    /// - `target_epoch`: The attestation target epoch (for slashing check).
    /// - `signing_root`: The pre-computed signing root (caller applies domain).
    /// - `gvr`: Genesis validators root — passed to `PubkeyScopedDb` for the
    ///   M-6 GVR pinning check.
    /// - `client_cn`: mTLS client CN for the audit-log origin field.  Pass the CN
    ///   extracted by the gRPC handler, or `AUDIT_CN_DEFAULT` when no mTLS context
    ///   is available.
    ///
    /// # Returns
    ///
    /// On success: the raw BLS signature bytes (96 bytes).
    ///
    /// # Defense-in-depth
    ///
    /// Identical flow to `sign_block`: outer `gate_decision` →
    /// [`sign_slashable`] with [`TimeoutPolicy::DiscardStagedRow`].
    /// On reserve error → `SlashingBlocked` (epoch consumed).
    /// On reserve-time persist failure → `CommitFailed` (nothing written;
    /// same-root retry safe). On timeout or ambiguous sign errors with Discard →
    /// `reconcile_unsigned` (a failed delete retains). See
    /// [`SigningGateError::SigningFailed`]. Discard applies to the full
    /// [`crate::TimeoutPolicy`] scope on the gate path (in-process backends).
    pub async fn sign_attestation(
        &self,
        pubkey: &PublicKey,
        source_epoch: u64,
        target_epoch: u64,
        signing_root: Root,
        gvr: Root,
        client_cn: &str,
    ) -> Result<Vec<u8>, SigningGateError> {
        let pubkey_hex = hex::encode(pubkey.to_bytes());

        // Entry check: enablement, then admission (no lock). Core re-checks both.
        self.gate_decision(pubkey, SigningDuty::Attestation).inspect_err(|e| {
            warn!(
                pubkey = %TruncatedPubkey::new(&pubkey_hex),
                source_epoch,
                target_epoch,
                error = %e,
                "SigningGate: sign_attestation refused at entry"
            );
        })?;

        sign_slashable(SignSlashableRequest {
            locks: self.locks.as_ref(),
            pubkey,
            enablement: Arc::clone(&self.enablement),
            signer: Arc::clone(&self.signer),
            signing_root,
            sign_timeout: self.sign_timeout,
            policy: TimeoutPolicySource::Fixed(self.timeout_policy),
            hooks: Arc::new(StandardSlashableHooks::attestation(Arc::clone(&self.metrics))),
            metrics: Arc::clone(&self.metrics),
            op_name: "sign_attestation",
            slashing_db: Arc::clone(&self.slashing_db),
            client_cn: client_cn.to_string(),
            gvr,
            kind: SlashableKind::Attestation { source_epoch, target_epoch },
            fork_name: None,
            #[cfg(any(test, feature = "test-utils"))]
            pre_reserve_barrier: None,
        })
        .await
    }

    // ── Non-slashable signing methods ─────────────────────────────────────────
    //
    // Non-slashable methods: `gate_decision` (`Result`, fail-closed) then
    // [`sign_nonslashable_core`]. No slashing DB, no spawn_blocking.
    //
    // Error mapping is uniform: timeout/generic → SigningFailed,
    // KeyNotFound → KeyNotFound (explicit, not folded into Display).

    /// Facade wrapper: `gate_decision` then [`sign_nonslashable_core`].
    ///
    /// Maps the core's neutral [`NonSlashableFailure`] onto [`SigningGateError`].
    /// A sign-start refusal before the backend call and a signature dropped
    /// after it each log one WARN that names the [`crate::StartRefusal`]
    /// cause, and return [`crate::StartRefusal::error`]. The no-lock
    /// invariant lives on the core helper.
    async fn sign_nonslashable(
        &self,
        pubkey: &PublicKey,
        signing_root: Root,
        duty: SigningDuty,
        op_name: &str,
    ) -> Result<Vec<u8>, SigningGateError> {
        let pubkey_hex = hex::encode(pubkey.to_bytes());

        // Same gate_decision point as slashable paths. `op_name` is the log
        // and metrics label. The exit unlock is `duty`.
        self.gate_decision(pubkey, duty).inspect_err(|e| {
            warn!(
                pubkey = %TruncatedPubkey::new(&pubkey_hex),
                op = op_name,
                error = %e,
                "SigningGate: non-slashable sign refused at entry"
            );
        })?;

        match sign_nonslashable_core(
            self.enablement.as_ref(),
            self.signer.as_ref(),
            pubkey,
            signing_root,
            self.sign_timeout,
            duty,
            None,
        )
        .await
        {
            Ok(sig) => Ok(sig.to_bytes().to_vec()),
            // With no store gate, the start check reads only the detection latch.
            Err(NonSlashableFailure::Refused(refusal)) => {
                warn!(
                    pubkey = %TruncatedPubkey::new(&pubkey_hex),
                    op = op_name,
                    refusal = %refusal,
                    "SigningGate: the sign-start check refused the sign before the backend call"
                );
                Err(refusal.error())
            }
            Err(NonSlashableFailure::Dropped(refusal)) => {
                warn!(
                    pubkey = %TruncatedPubkey::new(&pubkey_hex),
                    op = op_name,
                    refusal = %refusal,
                    "SigningGate: the signer dropped the signature after the backend returned"
                );
                Err(refusal.error())
            }
            Err(NonSlashableFailure::Blocked) => {
                warn!(
                    pubkey = %TruncatedPubkey::new(&pubkey_hex),
                    op = op_name,
                    "SigningGate: non-slashable sign blocked by doppelganger gate"
                );
                Err(SigningGateError::BlockedByDoppelganger)
            }
            Err(NonSlashableFailure::TimedOut { after }) => {
                error!(
                    pubkey = %TruncatedPubkey::new(&pubkey_hex),
                    op = op_name,
                    timeout_secs = after.as_secs_f64(),
                    "SigningGate: non-slashable signer timed out"
                );
                Err(SigningGateError::SigningFailed("signer timed out".to_string()))
            }
            Err(NonSlashableFailure::KeyNotFound) => {
                warn!(
                    pubkey = %TruncatedPubkey::new(&pubkey_hex),
                    op = op_name,
                    "SigningGate: non-slashable key not found"
                );
                Err(SigningGateError::KeyNotFound)
            }
            Err(NonSlashableFailure::Backend(e)) => {
                error!(
                    pubkey = %TruncatedPubkey::new(&pubkey_hex),
                    op = op_name,
                    error = %e,
                    "SigningGate: non-slashable signer error"
                );
                // Public gate methods take a precomputed signing_root; fork is not
                // on this API. Bounded `unknown` rather than a request string.
                self.metrics.record_signing_error(
                    &e,
                    crate::metrics::sign_type_from_op_name(op_name),
                    crate::metrics::rejection_reason::UNKNOWN,
                );
                Err(SigningGateError::SigningFailed(e.to_string()))
            }
        }
    }

    /// Sign a sync committee message.
    ///
    /// Non-slashable: gate check → BLS sign, NO slashing-DB staging.
    ///
    /// # Parameters
    ///
    /// - `pubkey`: The validator's BLS public key.
    /// - `signing_root`: The pre-computed signing root (caller applies
    ///   `DOMAIN_SYNC_COMMITTEE` domain).
    pub async fn sign_sync_committee_message(
        &self,
        pubkey: &PublicKey,
        signing_root: Root,
    ) -> Result<Vec<u8>, SigningGateError> {
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::SyncCommitteeMessage,
            "sign_sync_committee_message",
        )
        .await
    }

    /// Sign an aggregate-and-proof.
    ///
    /// # Chain-of-custody invariant (SS-2 / SS-3)
    ///
    /// An `AggregateAndProof` is **NOT** itself slashable; its inner
    /// `Attestation` is, and the caller MUST have already signed that inner
    /// attestation via `sign_attestation` (which staged the slashing watermark).
    ///
    /// This method therefore does **NOT** touch the slashing DB.  Running
    /// attestation-slashing staging here would be wrong on two counts:
    ///   a) it would double-stage the attestation rows (the inner attestation
    ///      was already committed by `sign_attestation`), breaking the
    ///      EIP-3076 replay-detection logic; and
    ///   b) it would re-interpret the outer `AggregateAndProof` as an
    ///      independent attestation, mis-attributing epochs/roots.
    ///
    /// The SS-2/SS-3 core fix — removing the erroneous attestation-staging from
    /// `bin/rvc-signer/src/service.rs` — landed in Issue 2.10a by routing every
    /// aggregate handler through this method.  Phase 4 Issue 4.9 covers the
    /// end-to-end aggregator flow + orchestrator side.
    ///
    /// # Parameters
    ///
    /// - `pubkey`: The validator's BLS public key.
    /// - `signing_root`: The pre-computed signing root (caller applies
    ///   `DOMAIN_AGGREGATE_AND_PROOF` domain).
    pub async fn sign_aggregate_and_proof(
        &self,
        pubkey: &PublicKey,
        signing_root: Root,
    ) -> Result<Vec<u8>, SigningGateError> {
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::AggregateAndProof,
            "sign_aggregate_and_proof",
        )
        .await
    }

    /// Sign a payload attestation (PTC).
    ///
    /// Non-slashable: gate check → BLS sign, NO slashing-DB staging.
    ///
    /// # Parameters
    ///
    /// - `pubkey`: The validator's BLS public key.
    /// - `signing_root`: The pre-computed signing root (caller applies
    ///   `DOMAIN_PTC_ATTESTER` domain over the `PayloadAttestationData` HTR).
    pub async fn sign_payload_attestation(
        &self,
        pubkey: &PublicKey,
        signing_root: Root,
    ) -> Result<Vec<u8>, SigningGateError> {
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::PayloadAttestation,
            "sign_payload_attestation",
        )
        .await
    }

    /// Sign proposer preferences.
    ///
    /// Non-slashable: gate check → BLS sign, NO slashing-DB staging.
    ///
    /// # Parameters
    ///
    /// - `pubkey`: The validator's BLS public key.
    /// - `signing_root`: The pre-computed signing root (caller applies
    ///   `DOMAIN_PROPOSER_PREFERENCES` over the `ProposerPreferences` HTR).
    pub async fn sign_proposer_preferences(
        &self,
        pubkey: &PublicKey,
        signing_root: Root,
    ) -> Result<Vec<u8>, SigningGateError> {
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::ProposerPreferences,
            "sign_proposer_preferences",
        )
        .await
    }

    /// Sign a contribution-and-proof.
    ///
    /// Non-slashable: gate check → BLS sign, NO slashing-DB staging.
    ///
    /// # Parameters
    ///
    /// - `pubkey`: The validator's BLS public key.
    /// - `signing_root`: The pre-computed signing root (caller applies
    ///   `DOMAIN_CONTRIBUTION_AND_PROOF` domain).
    pub async fn sign_contribution_and_proof(
        &self,
        pubkey: &PublicKey,
        signing_root: Root,
    ) -> Result<Vec<u8>, SigningGateError> {
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::ContributionAndProof,
            "sign_contribution_and_proof",
        )
        .await
    }

    /// Sign an attester selection proof (`DOMAIN_SELECTION_PROOF` over the slot).
    ///
    /// Non-slashable: gate check → BLS sign, no slashing-DB staging.
    /// Sync-committee selection proofs use [`Self::sign_sync_committee_selection_proof`].
    ///
    /// # Parameters
    ///
    /// - `pubkey`: The validator's BLS public key.
    /// - `signing_root`: The pre-computed signing root (caller applies
    ///   `DOMAIN_SELECTION_PROOF` over the slot).
    pub async fn sign_selection_proof(
        &self,
        pubkey: &PublicKey,
        signing_root: Root,
    ) -> Result<Vec<u8>, SigningGateError> {
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::SelectionProof,
            "sign_selection_proof",
        )
        .await
    }

    /// Sign a sync committee selection proof.
    ///
    /// Non-slashable: gate check → BLS sign, no slashing-DB staging.
    ///
    /// # Parameters
    ///
    /// - `pubkey`: The validator's BLS public key.
    /// - `signing_root`: The pre-computed signing root (caller applies
    ///   `DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF`).
    pub async fn sign_sync_committee_selection_proof(
        &self,
        pubkey: &PublicKey,
        signing_root: Root,
    ) -> Result<Vec<u8>, SigningGateError> {
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::SyncCommitteeSelectionProof,
            "sign_sync_committee_selection_proof",
        )
        .await
    }

    /// Sign a RANDAO reveal.
    ///
    /// Non-slashable: gate check → BLS sign, NO slashing-DB staging.
    ///
    /// # Parameters
    ///
    /// - `pubkey`: The validator's BLS public key.
    /// - `signing_root`: The pre-computed signing root (caller applies
    ///   `DOMAIN_RANDAO` domain over the epoch SSZ-encoded as `Epoch`).
    pub async fn sign_randao_reveal(
        &self,
        pubkey: &PublicKey,
        signing_root: Root,
    ) -> Result<Vec<u8>, SigningGateError> {
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::RandaoReveal,
            "sign_randao_reveal",
        )
        .await
    }

    /// Sign a voluntary exit.
    ///
    /// Non-slashable: gate check → BLS sign, NO slashing-DB staging.
    ///
    /// # Parameters
    ///
    /// - `pubkey`: The validator's BLS public key.
    /// - `signing_root`: The pre-computed signing root (caller applies
    ///   `DOMAIN_VOLUNTARY_EXIT` domain, capped at Capella per EIP-7044).
    pub async fn sign_voluntary_exit(
        &self,
        pubkey: &PublicKey,
        signing_root: Root,
    ) -> Result<Vec<u8>, SigningGateError> {
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::VoluntaryExit,
            "sign_voluntary_exit",
        )
        .await
    }

    /// Sign a builder registration.
    ///
    /// Non-slashable: gate check → BLS sign, NO slashing-DB staging.
    ///
    /// # Parameters
    ///
    /// - `pubkey`: The validator's BLS public key.
    /// - `signing_root`: The pre-computed signing root (caller applies
    ///   `DOMAIN_APPLICATION_BUILDER` domain with zeroed genesis root).
    pub async fn sign_builder_registration(
        &self,
        pubkey: &PublicKey,
        signing_root: Root,
    ) -> Result<Vec<u8>, SigningGateError> {
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::BuilderRegistration,
            "sign_builder_registration",
        )
        .await
    }

    /// Sign a builder request auth (`DOMAIN_BUILDER_REQUEST_AUTH`).
    ///
    /// Non-slashable: gate check → BLS sign, NO slashing-DB staging.
    pub async fn sign_builder_request_auth(
        &self,
        pubkey: &PublicKey,
        signing_root: Root,
    ) -> Result<Vec<u8>, SigningGateError> {
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::BuilderRequestAuth,
            "sign_builder_request_auth",
        )
        .await
    }

    /// Sign a self-build execution payload envelope (`DOMAIN_BEACON_BUILDER`).
    ///
    /// Non-slashable: gate check → BLS sign, NO slashing-DB staging.
    pub async fn sign_execution_payload_envelope(
        &self,
        pubkey: &PublicKey,
        signing_root: Root,
    ) -> Result<Vec<u8>, SigningGateError> {
        self.sign_nonslashable(
            pubkey,
            signing_root,
            SigningDuty::ExecutionPayloadEnvelope,
            "sign_execution_payload_envelope",
        )
        .await
    }
}
