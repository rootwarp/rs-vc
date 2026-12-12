//! gRPC signer service implementation.
//!
//! # V2 service (`SignerService` from `signer.v2.proto`)
//! Typed v2 RPCs (legacy plus Gloas-safe `SignBlockHeader` / `SignRoot`) route
//! through `SigningGate` (Issue 2.10a — D-3).  The legacy v1 raw-root proto
//! surface was retired in RF2-17; only `signer.v2` is compiled and registered.
//!
//! # Gate routing (D-3 wiring, Issue 2.10a)
//!
//! Every typed v2 handler now routes through `SigningGate::sign_*`:
//!
//! - Slashable handlers (`sign_beacon_block`, `sign_blinded_beacon_block`,
//!   `sign_attestation_data`): `gate.sign_block` / `gate.sign_attestation`.
//!   The gate manages: per-pubkey lock → doppelganger check →
//!   stage → sign (timeout) → commit/discard.
//!
//! - Non-slashable handlers: `gate.sign_*` (gate check → sign, NO slashing DB).
//!
//! # AlwaysEnabled enablement
//!
//! The standalone `rvc-signer` is a remote signer.  Doppelganger detection is
//! a VC-side concern (the orchestrator enforces it; wired in 2.10b/main.rs).
//! The bin's gate therefore uses an `AlwaysEnabled` `SigningEnablement` so that
//! the doppelganger check always passes here.  The gate still provides:
//! - Slashing protection (stage → commit/discard with `SlashingDb`)
//! - Per-pubkey serialization locks (`ValidatorLockMap`)
//! - Sign timeout (BUG-003 mitigation)
//!
//! # SS-2/SS-3 fix (aggregate-and-proof, Issue 2.10a)
//!
//! The previous `sign_aggregate_and_proof` handler erroneously called
//! `stage_attestation` on the inner attestation's epochs.  This constituted:
//! - SS-2: double-staging an attestation that the VC already committed via
//!   `sign_attestation`.
//! - SS-3: treating `DOMAIN_AGGREGATE_AND_PROOF` signing roots as attestation
//!   slashing watermarks.
//!
//! Routing through `gate.sign_aggregate_and_proof` removes the attestation
//! staging.  The gate's `sign_aggregate_and_proof` is explicitly non-slashable
//! per the Ethereum consensus spec.

use std::sync::Arc;
use std::time::Duration;

use observability::logging::{fields, record_display, TruncatedPubkey};
use tonic::{Request, Response, Status};
use tracing::{Instrument, Span};
use tree_hash::TreeHash;

use crate::audit;
use crate::backend::signer_adapter::SigningBackendAsSigner;
use crate::backend::{PartialSignDuty, SigningBackend, SigningBackendError};
use crate::config::DvtAllowedDuties;
use crate::grpc_common::{
    block_body_layout, decode_attestation, decode_attestation_data, decode_beacon_block,
    decode_beacon_block_header, decode_blinded_beacon_block, decode_block_fork_info,
    decode_electra_attestation, decode_fork_info, decode_proposer_preferences,
    decode_sync_committee_contribution, root_duty_plan, validate_electra_aggregate_fork_id,
    validate_legacy_aggregate_fork_id, validate_pubkey, validate_root32, validate_selection_proof,
    validate_transport_fork_id,
};
use crate::metrics::{grpc_sign_type, SignerMetrics};
use crate::sign_plan::{
    dispatch_non_slashable, dispatch_slashable, plan_builder_registration, plan_sign,
    plan_voluntary_exit, DispatchError, NonSlashableOp, PlanInput, RequestCtx,
};
use crate::trace_ctx;

// V2 imports
use crate::proto::signer_v2::partial_sign_typed_duty_request::Duty as TypedDuty;
use crate::proto::signer_v2::signer_service_server::SignerService as SignerServiceV2;
use crate::proto::signer_v2::{
    BuilderRegistrationDuty, Duty, ForkInfo, GetStatusRequest as GetStatusRequestV2,
    GetStatusResponse as GetStatusResponseV2, ListPublicKeysRequest as ListPublicKeysRequestV2,
    ListPublicKeysResponse as ListPublicKeysResponseV2, SignAggregateAndProofRequest,
    SignAttestationDataRequest, SignBeaconBlockRequest, SignBlindedBeaconBlockRequest,
    SignBlockHeaderRequest, SignBuilderRegistrationRequest, SignContributionAndProofRequest,
    SignElectraAggregateAndProofRequest, SignRandaoRevealRequest, SignResponse as SignResponseV2,
    SignRootRequest, SignSelectionProofRequest, SignSyncAggregatorSelectionDataRequest,
    SignSyncCommitteeMessageRequest, SignVoluntaryExitRequest, SyncSelectionDuty,
    VoluntaryExitDuty,
};

use crypto::PublicKey;
use eth_types::{
    AggregateAndProof, BeaconBlockHeader, ContributionAndProof, ElectraAggregateAndProof,
    SyncAggregatorSelectionData, ValidatorRegistrationV1, VoluntaryExit,
};
use signer::{SigningGate, SigningGateError, ValidatorLockMap};
use slashing::SlashingDb; // kept for new_v2 constructor parameter type

/// Default per-sign timeout passed to the gate: 4 seconds.
///
/// Well under a 12-second Ethereum slot.  Bounds the SQLite write-lock hold
/// duration per BUG-003.  The `with_sign_timeout` builder is available but
/// not yet wired to a CLI flag; it exists for future operator configuration.
const DEFAULT_SIGN_TIMEOUT: Duration = Duration::from_secs(4);

// ─────────────────────────────────────────────────────────────────────────────
// AlwaysEnabled — the standalone signer's gate enablement
// ─────────────────────────────────────────────────────────────────────────────

/// A `SigningEnablement` that always allows signing.
///
/// The standalone `rvc-signer` is a REMOTE signer; doppelganger detection is a
/// VC-side concern (the orchestrator wired in 2.10b/main.rs enforces it).
/// The gate here provides slashing-protection + per-pubkey-lock layers only;
/// the doppelganger gate is effectively a no-op.
struct AlwaysEnabled;

impl signer::SigningEnablement for AlwaysEnabled {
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

// ─────────────────────────────────────────────────────────────────────────────
// SignerServiceImpl
// ─────────────────────────────────────────────────────────────────────────────

pub struct SignerServiceImpl {
    backend: Arc<dyn SigningBackend>,
    backend_name: String,
    metrics: Option<Arc<SignerMetrics>>,
    /// Gate — `None` when no slashing DB is configured.
    ///
    /// Slashable sign requests fail-closed with `Status::internal` when the gate
    /// is absent (same `require_db` semantics as before).  The gate internally
    /// holds the `Arc<SlashingDb>` so the DB stays alive for the service lifetime.
    ///
    /// Stored as `Arc<SigningGate>` so the **same** gate instance can be shared
    /// across transports (gRPC here, HTTP in Phase 3): the gate is built once at
    /// the composition root (`run_serve`, ADR-003) and cloned into each transport,
    /// keeping slashing protection and the in-memory `ValidatorLockMap` unified
    /// (FR-26).
    gate: Option<Arc<SigningGate>>,
    /// Optional client-CN allow-list for the primary (non-DVT) path (SEC-4).
    ///
    /// When `Some`, only listed mTLS CNs may invoke signing RPCs (exact,
    /// case-sensitive match; `"unknown"` is rejected unless explicitly listed).
    /// When `None`, all mTLS clients are accepted (backward compatible; startup
    /// logs a warning). mTLS remains mandatory either way.
    client_cn_allow_list: Option<Arc<audit::ClientCnAllowList>>,
    /// Network genesis fork version ([`eth_types::NetworkPreset`]).
    ///
    /// Sole source for builder-registration domain computation across gRPC and
    /// HTTP. Default is mainnet (`0x00000000`).
    genesis_fork_version: [u8; 4],
    allowed_duties: DvtAllowedDuties,
}

/// The fork for a peer. A signing root does not use the other `ForkInfo` fields.
fn peer_fork_info(fork_version: [u8; 4], gvr: [u8; 32]) -> ForkInfo {
    ForkInfo {
        previous_version: fork_version.to_vec(),
        current_version: fork_version.to_vec(),
        epoch: 0,
        genesis_validators_root: gvr.to_vec(),
    }
}

fn header_duty(header: &BeaconBlockHeader, fork_info: ForkInfo, fork_id: u32) -> PartialSignDuty {
    PartialSignDuty::BlockHeader {
        fork_info,
        header: crate::proto::signer_v2::BeaconBlockHeader {
            slot: header.slot,
            proposer_index: header.proposer_index,
            parent_root: header.parent_root.to_vec(),
            state_root: header.state_root.to_vec(),
            body_root: header.body_root.to_vec(),
        },
        fork_id,
    }
}

impl SignerServiceImpl {
    /// Create a service with no slashing DB / gate (insecure / tests only).
    ///
    /// Production with a DB should use `new_v2` or `new_v2_with_gate`.
    /// Without a gate, slashable RPCs fail closed; non-slashable RPCs fall
    /// through to the backend (BUG-001).
    pub fn new(backend: Arc<dyn SigningBackend>, backend_name: String) -> Self {
        Self {
            backend,
            backend_name,
            metrics: None,
            gate: None,
            client_cn_allow_list: None,
            genesis_fork_version: crate::sign_plan::builder_fork_version_mainnet(),
            allowed_duties: DvtAllowedDuties::default(),
        }
    }

    /// Create a v2-capable service with an embedded slashing DB and `SigningGate`.
    ///
    /// The gate is built from:
    /// - `slashing_db`: provides slashing protection for block and attestation paths.
    /// - `SigningBackendAsSigner` adapter: wraps the backend as `Arc<dyn crypto::Signer>`.
    /// - `AlwaysEnabled` enablement: doppelganger detection is the calling VC's
    ///   responsibility; the gate here provides slashing + lock layers only.
    /// - A fresh `ValidatorLockMap`: per-pubkey serialization.
    /// - Default 4-second sign timeout (BUG-003 mitigation).
    pub fn new_v2(
        backend: Arc<dyn SigningBackend>,
        backend_name: String,
        slashing_db: Arc<SlashingDb>,
        gate_metrics: signer::SignerMetrics,
    ) -> Self {
        let gate = Arc::new(Self::build_gate(Arc::clone(&backend), slashing_db, gate_metrics));
        Self::new_v2_with_gate(backend, backend_name, gate)
    }

    /// Build the shared [`SigningGate`] from a backend + slashing DB.
    ///
    /// Hoisted out of `new_v2` (ADR-003) so the composition root (`run_serve`)
    /// can build **one** gate and inject the same `Arc<SigningGate>` into every
    /// transport (gRPC here, HTTP in Phase 3), keeping slashing protection and the
    /// in-memory per-pubkey `ValidatorLockMap` unified across transports (FR-26).
    ///
    /// Construction is unchanged from the previous in-`new_v2` build:
    /// - `SigningBackendAsSigner` adapter wraps the backend as `Arc<dyn crypto::Signer>`.
    /// - `AlwaysEnabled` enablement (doppelganger is the calling VC's concern).
    /// - A fresh `ValidatorLockMap` for per-pubkey serialization.
    /// - Default 4-second sign timeout (BUG-003 mitigation).
    /// - `gate_metrics`: the handles of the `signer` crate that the gate reports on.
    pub fn build_gate(
        backend: Arc<dyn SigningBackend>,
        slashing_db: Arc<SlashingDb>,
        gate_metrics: signer::SignerMetrics,
    ) -> SigningGate {
        let adapted_signer = Arc::new(SigningBackendAsSigner(backend)) as Arc<dyn crypto::Signer>;
        SigningGate::new_with_raw_signer(
            slashing_db,
            Arc::new(AlwaysEnabled),
            adapted_signer,
            Arc::new(ValidatorLockMap::new()),
            DEFAULT_SIGN_TIMEOUT,
            gate_metrics,
        )
    }

    /// Create a v2-capable service from an already-built, shared `Arc<SigningGate>`.
    ///
    /// This is the injection point for the hoisted gate (ADR-003): `run_serve`
    /// builds the gate once and passes a clone here and (Phase 3) into the HTTP
    /// `Web3SignerState`, so both transports share one signing authority.
    pub fn new_v2_with_gate(
        backend: Arc<dyn SigningBackend>,
        backend_name: String,
        gate: Arc<SigningGate>,
    ) -> Self {
        Self {
            backend,
            backend_name,
            metrics: None,
            gate: Some(gate),
            client_cn_allow_list: None,
            genesis_fork_version: crate::sign_plan::builder_fork_version_mainnet(),
            allowed_duties: DvtAllowedDuties::default(),
        }
    }

    pub fn with_metrics(mut self, metrics: Arc<SignerMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// The shared [`SigningGate`] injected at the composition root (FR-26), if any.
    ///
    /// Used by server-phase tests to assert gRPC and HTTP hold the same `Arc`.
    #[cfg(test)]
    pub(crate) fn shared_gate(&self) -> Option<&Arc<SigningGate>> {
        self.gate.as_ref()
    }

    /// The shared [`SignerMetrics`] registry injected at the composition root.
    #[cfg(test)]
    pub(crate) fn shared_metrics(&self) -> Option<&Arc<SignerMetrics>> {
        self.metrics.as_ref()
    }

    /// Set the network genesis fork version used for builder registration
    /// and builder request auth (genesis-fork + zero-GVR duties).
    ///
    /// Both gRPC and HTTP must be configured with the same value (typically from
    /// [`eth_types::NetworkPreset`]) so identical registrations produce identical
    /// signatures across transports.
    pub fn with_genesis_fork_version(mut self, genesis_fork_version: [u8; 4]) -> Self {
        self.genesis_fork_version = genesis_fork_version;
        self
    }

    /// Set the duties that the operator allows for a backend with peers. Default: none.
    pub fn with_allowed_duties(mut self, allowed_duties: DvtAllowedDuties) -> Self {
        self.allowed_duties = allowed_duties;
        self
    }

    /// Attach an optional primary-path client-CN allow-list (SEC-4).
    ///
    /// Builder-style; call after `new` / `new_v2` / `new_v2_with_gate`.
    pub fn with_client_cn_allow_list(
        mut self,
        allow_list: Option<Arc<audit::ClientCnAllowList>>,
    ) -> Self {
        self.client_cn_allow_list = allow_list;
        self
    }

    /// Build a [`RequestCtx`] with this service's network genesis fork version.
    fn request_ctx(
        &self,
        client_cn: String,
        pubkey: PublicKey,
        pubkey_bytes: [u8; 48],
        rpc_type: &'static str,
    ) -> RequestCtx {
        RequestCtx {
            client_cn,
            pubkey,
            pubkey_bytes,
            rpc_type,
            genesis_fork_version: self.genesis_fork_version,
        }
    }

    /// Resolve builder-registration genesis fork version.
    ///
    /// The configured network genesis is the sole source. An empty request field
    /// accepts the server value; a non-empty field must be exactly 4 bytes and
    /// equal the server network (catches client/server network mismatch).
    #[allow(clippy::result_large_err)]
    fn resolve_builder_genesis_fork_version(
        &self,
        request_bytes: &[u8],
    ) -> Result<[u8; 4], Status> {
        if request_bytes.is_empty() {
            return Ok(self.genesis_fork_version);
        }
        let requested: [u8; 4] = request_bytes.try_into().map_err(|_| {
            Status::invalid_argument(format!(
                "genesis_fork_version must be 4 bytes, got {}",
                request_bytes.len()
            ))
        })?;
        if requested != self.genesis_fork_version {
            return Err(Status::invalid_argument(
                "genesis_fork_version does not match server network configuration",
            ));
        }
        Ok(self.genesis_fork_version)
    }

    /// Override the sign timeout on the embedded gate (builder style).
    ///
    /// Available for future CLI-flag wiring; not yet operator-configurable.
    /// Has no effect when no gate is present (i.e. `new()` path).
    pub fn with_sign_timeout(mut self, timeout: Duration) -> Self {
        if let Some(gate) = self.gate.take() {
            // The gate is shared via `Arc` (FR-26).  Re-timing only makes sense
            // before the gate is cloned into another transport, i.e. while this
            // `Arc` is the sole owner — in that case `try_unwrap` succeeds and the
            // behavior is identical to the pre-hoist value-typed gate.  If the gate
            // is already shared, leave the timeout untouched rather than break the
            // shared-instance invariant.
            match Arc::try_unwrap(gate) {
                Ok(g) => self.gate = Some(Arc::new(g.with_sign_timeout(timeout))),
                Err(shared) => self.gate = Some(shared),
            }
        }
        self
    }

    /// Borrow the gate or return an `internal` status if it's missing.
    ///
    /// Used only by **slashable** handlers (block + attestation), which must fail
    /// closed when no slashing DB is configured.
    #[allow(clippy::result_large_err)]
    fn require_gate(&self) -> Result<&SigningGate, Status> {
        self.gate.as_deref().ok_or_else(|| {
            Status::internal(
                "slashing protection database is not configured; \
                 restart with a valid --data-dir or --disable-slashing-protection + \
                 RVC_ALLOW_INSECURE=true",
            )
        })
    }

    /// The gate for one duty.
    ///
    /// A backend with peers signs `duty` through them. Other backends use the
    /// shared gate, and `duty` is not built. `None` when no gate is configured.
    #[allow(clippy::result_large_err)]
    fn gate_for(
        &self,
        duty: impl FnOnce() -> Result<PartialSignDuty, String>,
    ) -> Result<Option<Arc<SigningGate>>, Status> {
        let Some(gate) = &self.gate else { return Ok(None) };
        Ok(Some(match Arc::clone(&self.backend).peer_backend() {
            Some(peers) => {
                let duty = duty().map_err(Status::invalid_argument)?;
                if let PartialSignDuty::Typed { duty, .. } = &duty {
                    self.allowed_duties.check(duty).map_err(Status::permission_denied)?;
                }
                Arc::new(gate.for_remote_duty(peers.duty_signer(duty)))
            }
            None => Arc::clone(gate),
        }))
    }

    /// Sign an aggregate-and-proof `object_root` on the non-slashable gate path.
    /// A DVT peer gets the same root on `PartialSignRoot` (`AGGREGATE_AND_PROOF`).
    #[allow(clippy::result_large_err)]
    async fn sign_aggregate_object_root(
        &self,
        client_cn: String,
        pubkey_bytes: [u8; 48],
        (fork_version, gvr): ([u8; 4], [u8; 32]),
        fork_id: u32,
        object_root: [u8; 32],
    ) -> Result<Vec<u8>, Status> {
        let plan = plan_sign(&PlanInput::AggregateAndProof { object_root, fork_version, gvr });
        let ctx = self.request_ctx(
            client_cn,
            pubkey_from_bytes(&pubkey_bytes)?,
            pubkey_bytes,
            grpc_sign_type::AGGREGATE_AND_PROOF,
        );
        let gate = self.gate_for(|| {
            Ok(PartialSignDuty::Root {
                fork_info: peer_fork_info(fork_version, gvr),
                object_root: object_root.to_vec(),
                duty: Duty::AggregateAndProof as i32,
                fork_id,
            })
        })?;
        dispatch_non_slashable(
            gate.as_deref(),
            self.backend.as_ref(),
            self.metrics.as_deref(),
            &self.backend_name,
            &ctx,
            &plan,
            NonSlashableOp::AggregateAndProof,
        )
        .await
        .map_err(dispatch_err_to_status)
    }

    /// [`Self::gate_for`] a slashable duty, which must not sign without a gate.
    #[allow(clippy::result_large_err)]
    fn slashable_gate_for(
        &self,
        duty: impl FnOnce() -> Result<PartialSignDuty, String>,
    ) -> Result<Arc<SigningGate>, Status> {
        self.require_gate()?;
        Ok(self.gate_for(duty)?.expect("require_gate checked the gate"))
    }

    /// Reject the request when a client-CN allow-list is configured and `client_cn`
    /// is not listed (SEC-4). Emits an audit-log entry on rejection so operators
    /// can see denied sign attempts. Runs before any signing / staging logic.
    #[allow(clippy::result_large_err)]
    fn authorize_client_cn(&self, client_cn: &str) -> Result<(), Status> {
        match audit::authorize_client_cn(self.client_cn_allow_list.as_deref(), client_cn) {
            Ok(()) => Ok(()),
            Err(status) => {
                audit::log_audit(&audit::AuditEntry {
                    timestamp: audit::now_rfc3339(),
                    pubkey_hex: String::new(),
                    client_cn: client_cn.to_string(),
                    backend: self.backend_name.clone(),
                    result: "client_cn_not_allowed".to_string(),
                    duration_ms: 0,
                    rpc: None,
                });
                Err(status)
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Non-slashable backend fallback (BUG-001 fix, Issue 2.10a review)
// ─────────────────────────────────────────────────────────────────────────────
//
// Pre-2.10a, non-slashable handlers called `backend.sign` directly.  Post-2.10a
// the gate owns signing, but the gate is `None` when `--disable-slashing-protection
// + RVC_ALLOW_INSECURE=true` is set (no DB, SignerServiceImpl::new path).
//
// Slashable handlers (block, attestation) keep `require_gate()` — fail-closed
// without a DB, correct.
//
// Non-slashable handlers must work without a DB.  When no gate is present they
// fall through to the backend via `finish_backend_sign` (which also records
// RF1-09 metrics), preserving pre-2.10a semantics.

/// Map a backend error to a gRPC `Status`.
fn backend_err_to_status(e: SigningBackendError) -> Status {
    match e {
        SigningBackendError::KeyNotFound(_) => Status::not_found("unknown public key"),
        other => {
            tracing::error!(error = %other, "signing backend error");
            Status::internal("internal signing error")
        }
    }
}

/// Map a SignPlan dispatcher error to gRPC `Status`.
///
/// Metrics are already recorded inside the dispatcher (A7 absorption).
#[allow(clippy::result_large_err)]
fn dispatch_err_to_status(e: DispatchError) -> Status {
    match e {
        DispatchError::Gate(ge) => gate_err_to_status(ge),
        DispatchError::Backend(be) => backend_err_to_status(be),
        DispatchError::GateRequired => Status::internal(
            "slashing protection database is not configured; \
             restart with a valid --data-dir or --disable-slashing-protection + \
             RVC_ALLOW_INSECURE=true",
        ),
        DispatchError::PlanMismatch => {
            tracing::error!("sign_plan dispatcher: plan class / entry-point mismatch");
            Status::internal("internal dispatch mismatch")
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

// Field validators + proto decode live in `crate::grpc_common` (shared with DVT).

/// Map a `SigningGateError` to a gRPC `Status` via shared [`signer::classify`].
///
/// Does **not** match on `SigningGateError` variants — only on [`GateErrClass`].
/// Sanitization, client messages, and server-side detail logging are owned by
/// the library classifier so HTTP cannot drift.
///
/// # Status mapping
///
/// | [`GateErrClass`] | gRPC code |
/// |---|---|
/// | `BlockedByDoppelganger` / `SlashingBlocked` | `FailedPrecondition` |
/// | `CommitFailed` / `Internal` | `Internal` |
/// | `KeyNotFound` | `NotFound` |
/// Map a gate error to gRPC `Status` via [`signer::classify`].
///
/// `pub(crate)` so the HTTP mapper's agreement test can call the same path.
pub(crate) fn gate_err_to_status(e: SigningGateError) -> Status {
    use signer::GateErrClass;
    let class = signer::classify(&e);
    class.emit_server_log();
    let msg = class.client_message().to_string();
    match class {
        GateErrClass::BlockedByDoppelganger | GateErrClass::SlashingBlocked { .. } => {
            Status::failed_precondition(msg)
        }
        GateErrClass::CommitFailed { .. } | GateErrClass::Internal { .. } => Status::internal(msg),
        GateErrClass::KeyNotFound => Status::not_found(msg),
    }
}

/// Encode a pubkey as `0x<hex>` for use in audit logs.
fn pubkey_hex(pubkey: &[u8; 48]) -> String {
    format!("0x{}", hex::encode(pubkey))
}

/// Convert a `PublicKey` from raw bytes, mapping failure to `Status::invalid_argument`.
#[allow(clippy::result_large_err)]
fn pubkey_from_bytes(bytes: &[u8; 48]) -> Result<PublicKey, Status> {
    PublicKey::from_bytes(bytes)
        .map_err(|_| Status::invalid_argument("pubkey bytes are not a valid BLS public key"))
}

// ─────────────────────────────────────────────────────────────────────────────
// V2 SignerService impl — all handlers route through SigningGate (D-3, Issue 2.10a)
// RF2-17: v1 SignerService trait impl and proto compilation are gone.
// ADR-010's hypothetical off-by-default insecure listener was never built; if
// needed later it can be rebuilt on the v2 surface.
// ─────────────────────────────────────────────────────────────────────────────

#[tonic::async_trait]
impl SignerServiceV2 for SignerServiceImpl {
    // ── SignBeaconBlock ───────────────────────────────────────────────────────

    #[allow(clippy::result_large_err)]
    async fn sign_beacon_block(
        &self,
        req: Request<SignBeaconBlockRequest>,
    ) -> Result<Response<SignResponseV2>, Status> {
        let span = trace_ctx::server_span("signer.v2.sign_beacon_block", req.metadata());
        async move {
            let client_cn = audit::cn::extract_client_cn(&req);
            self.authorize_client_cn(&client_cn)?;
            let r = req.into_inner();

            let pubkey_bytes = validate_pubkey(&r.pubkey)?;
            let pubkey_hex_str = pubkey_hex(&pubkey_bytes);
            record_display(
                &tracing::Span::current(),
                fields::PUBKEY,
                TruncatedPubkey::new(pubkey_hex_str.as_str()),
            );

            let (fork_version, gvr) = decode_block_fork_info(r.fork_info, r.fork_id)?;
            let block = decode_beacon_block(&r.block_ssz, r.fork_id)?;
            let slot = block.slot;
            Span::current().record("slot", slot);

            // SEC-6c: typed body leaf — malformed Electra body SSZ must error, not panic.
            let layout = block_body_layout(r.fork_id)?;
            let object_root = block.try_tree_hash_root_for_layout(layout).map_err(|e| {
                Status::invalid_argument(format!("invalid block body for tree_hash_root: {e}"))
            })?;
            let plan = plan_sign(&PlanInput::Block {
                object_root: object_root.0,
                slot,
                fork_version,
                gvr,
            });

            let ctx = self.request_ctx(
                client_cn.clone(),
                pubkey_from_bytes(&pubkey_bytes)?,
                pubkey_bytes,
                grpc_sign_type::BEACON_BLOCK,
            );
            let gate = self.slashable_gate_for(|| {
                let body_root = eth_types::body_tree_hash_root_for_layout(&block.body, layout)
                    .map_err(|e| format!("invalid block body: {e}"))?;
                let header = BeaconBlockHeader {
                    slot,
                    proposer_index: block.proposer_index,
                    parent_root: block.parent_root,
                    state_root: block.state_root,
                    body_root: body_root.0,
                };
                Ok(header_duty(&header, peer_fork_info(fork_version, gvr), r.fork_id))
            })?;
            let sig =
                dispatch_slashable(&gate, self.metrics.as_deref(), &self.backend_name, &ctx, &plan)
                    .await
                    .map_err(dispatch_err_to_status)?;

            tracing::info!(
                pubkey = %pubkey_hex_str,
                slot,
                client_cn = %client_cn,
                "sign_beacon_block: success"
            );
            Ok(Response::new(SignResponseV2 { signature: sig }))
        }
        .instrument(span)
        .await
    }

    // ── SignBlindedBeaconBlock ────────────────────────────────────────────────

    #[allow(clippy::result_large_err)]
    async fn sign_blinded_beacon_block(
        &self,
        req: Request<SignBlindedBeaconBlockRequest>,
    ) -> Result<Response<SignResponseV2>, Status> {
        let span = trace_ctx::server_span("signer.v2.sign_blinded_beacon_block", req.metadata());
        async move {
            let client_cn = audit::cn::extract_client_cn(&req);
            self.authorize_client_cn(&client_cn)?;
            let r = req.into_inner();

            let pubkey_bytes = validate_pubkey(&r.pubkey)?;
            let pubkey_hex_str = pubkey_hex(&pubkey_bytes);
            record_display(
                &tracing::Span::current(),
                fields::PUBKEY,
                TruncatedPubkey::new(pubkey_hex_str.as_str()),
            );

            let (fork_version, gvr) = decode_block_fork_info(r.fork_info, r.fork_id)?;
            let block = decode_blinded_beacon_block(&r.block_ssz, r.fork_id)?;
            let slot = block.slot;
            Span::current().record("slot", slot);

            let layout = block_body_layout(r.fork_id)?;
            let object_root = block.try_tree_hash_root_for_layout(layout).map_err(|e| {
                Status::invalid_argument(format!(
                    "invalid blinded block body for tree_hash_root: {e}"
                ))
            })?;
            let plan = plan_sign(&PlanInput::Block {
                object_root: object_root.0,
                slot,
                fork_version,
                gvr,
            });

            let ctx = self.request_ctx(
                client_cn.clone(),
                pubkey_from_bytes(&pubkey_bytes)?,
                pubkey_bytes,
                grpc_sign_type::BLINDED_BEACON_BLOCK,
            );
            let gate = self.slashable_gate_for(|| {
                let body_root =
                    eth_types::blinded_body_tree_hash_root_for_layout(&block.body, layout)
                        .map_err(|e| format!("invalid block body: {e}"))?;
                let header = BeaconBlockHeader {
                    slot,
                    proposer_index: block.proposer_index,
                    parent_root: block.parent_root,
                    state_root: block.state_root,
                    body_root: body_root.0,
                };
                Ok(header_duty(&header, peer_fork_info(fork_version, gvr), r.fork_id))
            })?;
            let sig =
                dispatch_slashable(&gate, self.metrics.as_deref(), &self.backend_name, &ctx, &plan)
                    .await
                    .map_err(dispatch_err_to_status)?;

            tracing::info!(
                pubkey = %pubkey_hex_str,
                slot,
                client_cn = %client_cn,
                "sign_blinded_beacon_block: success"
            );
            Ok(Response::new(SignResponseV2 { signature: sig }))
        }
        .instrument(span)
        .await
    }

    // ── SignRandaoReveal ──────────────────────────────────────────────────────

    /// Sign a RANDAO reveal over `epoch`. Not slashable.
    ///
    /// The handler does not use `fork_id`. The domain comes from `fork_info` only, and
    /// `epoch` has one layout. Thus `decode_fork_info` is sufficient.
    async fn sign_randao_reveal(
        &self,
        req: Request<SignRandaoRevealRequest>,
    ) -> Result<Response<SignResponseV2>, Status> {
        let span = trace_ctx::server_span("signer.v2.sign_randao_reveal", req.metadata());
        async move {
            let client_cn = audit::cn::extract_client_cn(&req);
            self.authorize_client_cn(&client_cn)?;
            let r = req.into_inner();

            let pubkey_bytes = validate_pubkey(&r.pubkey)?;
            let pubkey_hex_str = pubkey_hex(&pubkey_bytes);
            record_display(
                &tracing::Span::current(),
                fields::PUBKEY,
                TruncatedPubkey::new(pubkey_hex_str.as_str()),
            );

            let (fork_version, gvr) = decode_fork_info(r.fork_info)?;
            let epoch = r.epoch;
            Span::current().record("epoch", epoch);

            let plan = plan_sign(&PlanInput::Randao { epoch, fork_version, gvr });
            let ctx = self.request_ctx(
                client_cn,
                pubkey_from_bytes(&pubkey_bytes)?,
                pubkey_bytes,
                grpc_sign_type::RANDAO_REVEAL,
            );
            let gate = self.gate_for(|| {
                Ok(PartialSignDuty::Typed {
                    fork_info: peer_fork_info(fork_version, gvr),
                    duty: TypedDuty::RandaoEpoch(epoch),
                })
            })?;
            let sig = dispatch_non_slashable(
                gate.as_deref(),
                self.backend.as_ref(),
                self.metrics.as_deref(),
                &self.backend_name,
                &ctx,
                &plan,
                NonSlashableOp::RandaoReveal,
            )
            .await
            .map_err(dispatch_err_to_status)?;

            tracing::info!(
                pubkey = %pubkey_hex_str,
                epoch,
                "sign_randao_reveal: success"
            );
            Ok(Response::new(SignResponseV2 { signature: sig }))
        }
        .instrument(span)
        .await
    }

    // ── SignAttestationData ───────────────────────────────────────────────────

    /// Sign `AttestationData`. Slashable.
    ///
    /// `fork_id` does not change the signature: the domain comes from `fork_info` only, and
    /// `AttestationData` has one layout in each fork. DVT peers get `fork_id`, but they do
    /// not check or use it. Thus `decode_fork_info` is sufficient.
    #[allow(clippy::result_large_err)]
    async fn sign_attestation_data(
        &self,
        req: Request<SignAttestationDataRequest>,
    ) -> Result<Response<SignResponseV2>, Status> {
        let span = trace_ctx::server_span("signer.v2.sign_attestation_data", req.metadata());
        async move {
            let client_cn = audit::cn::extract_client_cn(&req);
            self.authorize_client_cn(&client_cn)?;
            let r = req.into_inner();

            let pubkey_bytes = validate_pubkey(&r.pubkey)?;
            let pubkey_hex_str = pubkey_hex(&pubkey_bytes);
            record_display(
                &tracing::Span::current(),
                fields::PUBKEY,
                TruncatedPubkey::new(pubkey_hex_str.as_str()),
            );

            let (fork_version, gvr) = decode_fork_info(r.fork_info)?;
            // EIP-7549 index-zeroing is the client's responsibility (H-2 / Phase 2).
            let (att_data, source_epoch, target_epoch) = decode_attestation_data(r.data.clone())?;
            Span::current().record("source_epoch", source_epoch);
            Span::current().record("target_epoch", target_epoch);

            let plan = plan_sign(&PlanInput::Attestation { data: att_data, fork_version, gvr });
            let ctx = self.request_ctx(
                client_cn.clone(),
                pubkey_from_bytes(&pubkey_bytes)?,
                pubkey_bytes,
                grpc_sign_type::ATTESTATION_DATA,
            );
            let gate = self.slashable_gate_for(|| {
                Ok(PartialSignDuty::AttestationData {
                    fork_info: peer_fork_info(fork_version, gvr),
                    data: r.data.unwrap_or_default(),
                    fork_id: r.fork_id,
                })
            })?;
            let sig =
                dispatch_slashable(&gate, self.metrics.as_deref(), &self.backend_name, &ctx, &plan)
                    .await
                    .map_err(dispatch_err_to_status)?;

            tracing::info!(
                pubkey = %pubkey_hex_str,
                source_epoch,
                target_epoch,
                client_cn = %client_cn,
                "sign_attestation_data: success"
            );
            Ok(Response::new(SignResponseV2 { signature: sig }))
        }
        .instrument(span)
        .await
    }

    // ── SignAggregateAndProof ─────────────────────────────────────────────────
    //
    // SS-2/SS-3: non-slashable. Aggregate staging is intentionally NOT performed.

    #[allow(clippy::result_large_err)]
    async fn sign_aggregate_and_proof(
        &self,
        req: Request<SignAggregateAndProofRequest>,
    ) -> Result<Response<SignResponseV2>, Status> {
        let span = trace_ctx::server_span("signer.v2.sign_aggregate_and_proof", req.metadata());
        async move {
            let client_cn = audit::cn::extract_client_cn(&req);
            self.authorize_client_cn(&client_cn)?;
            let r = req.into_inner();

            let pubkey_bytes = validate_pubkey(&r.pubkey)?;
            let pubkey_hex_str = pubkey_hex(&pubkey_bytes);
            record_display(
                &tracing::Span::current(),
                fields::PUBKEY,
                TruncatedPubkey::new(pubkey_hex_str.as_str()),
            );

            let (fork_version, gvr) = decode_block_fork_info(r.fork_info, r.fork_id)?;
            validate_legacy_aggregate_fork_id(r.fork_id)?;
            let attestation = decode_attestation(&r.aggregate_ssz, r.fork_id)?;
            let source_epoch = attestation.data.source.epoch;
            let target_epoch = attestation.data.target.epoch;
            Span::current().record("source_epoch", source_epoch);
            Span::current().record("target_epoch", target_epoch);

            let selection_proof = validate_selection_proof(&r.selection_proof)?;
            let agg_and_proof = AggregateAndProof {
                aggregator_index: r.aggregator_index,
                aggregate: attestation,
                selection_proof,
            };
            // Fallible HTR — match HTTP: oversize aggregation_bits → 400, never panic.
            let object_root = agg_and_proof
                .try_tree_hash_root()
                .map_err(|_| Status::invalid_argument("invalid aggregate_and_proof"))?;
            let sig = self
                .sign_aggregate_object_root(
                    client_cn.clone(),
                    pubkey_bytes,
                    (fork_version, gvr),
                    r.fork_id,
                    object_root.0,
                )
                .await?;

            tracing::info!(
                pubkey = %pubkey_hex_str,
                source_epoch,
                target_epoch,
                client_cn = %client_cn,
                "sign_aggregate_and_proof: success"
            );
            Ok(Response::new(SignResponseV2 { signature: sig }))
        }
        .instrument(span)
        .await
    }

    // ── SignElectraAggregateAndProof ──────────────────────────────────────────
    //
    // Electra and Fulu: the Attestation has committee_bits (EIP-7549). Same
    // non-slashable gate path and checks as SignAggregateAndProof.

    #[allow(clippy::result_large_err)]
    async fn sign_electra_aggregate_and_proof(
        &self,
        req: Request<SignElectraAggregateAndProofRequest>,
    ) -> Result<Response<SignResponseV2>, Status> {
        let span =
            trace_ctx::server_span("signer.v2.sign_electra_aggregate_and_proof", req.metadata());
        async move {
            let client_cn = audit::cn::extract_client_cn(&req);
            self.authorize_client_cn(&client_cn)?;
            let r = req.into_inner();

            let pubkey_bytes = validate_pubkey(&r.pubkey)?;
            let pubkey_hex_str = pubkey_hex(&pubkey_bytes);
            record_display(
                &tracing::Span::current(),
                fields::PUBKEY,
                TruncatedPubkey::new(pubkey_hex_str.as_str()),
            );

            let (fork_version, gvr) = decode_block_fork_info(r.fork_info, r.fork_id)?;
            validate_electra_aggregate_fork_id(r.fork_id)?;
            let attestation = decode_electra_attestation(&r.aggregate_ssz)?;
            let source_epoch = attestation.data.source.epoch;
            let target_epoch = attestation.data.target.epoch;
            Span::current().record("source_epoch", source_epoch);
            Span::current().record("target_epoch", target_epoch);

            let selection_proof = validate_selection_proof(&r.selection_proof)?;
            let agg_and_proof = ElectraAggregateAndProof {
                aggregator_index: r.aggregator_index,
                aggregate: attestation,
                selection_proof,
            };
            let object_root = agg_and_proof
                .try_tree_hash_root()
                .map_err(|_| Status::invalid_argument("invalid electra aggregate_and_proof"))?;
            let sig = self
                .sign_aggregate_object_root(
                    client_cn.clone(),
                    pubkey_bytes,
                    (fork_version, gvr),
                    r.fork_id,
                    object_root.0,
                )
                .await?;

            tracing::info!(
                pubkey = %pubkey_hex_str,
                source_epoch,
                target_epoch,
                client_cn = %client_cn,
                "sign_electra_aggregate_and_proof: success"
            );
            Ok(Response::new(SignResponseV2 { signature: sig }))
        }
        .instrument(span)
        .await
    }

    // ── SignSelectionProof ────────────────────────────────────────────────────

    /// Sign an attestation aggregator selection proof over `slot`. Not slashable.
    ///
    /// The request has no `fork_id`. The domain comes from `fork_info` only.
    async fn sign_selection_proof(
        &self,
        req: Request<SignSelectionProofRequest>,
    ) -> Result<Response<SignResponseV2>, Status> {
        let span = trace_ctx::server_span("signer.v2.sign_selection_proof", req.metadata());
        async move {
            let client_cn = audit::cn::extract_client_cn(&req);
            self.authorize_client_cn(&client_cn)?;
            let r = req.into_inner();

            let pubkey_bytes = validate_pubkey(&r.pubkey)?;
            let pubkey_hex_str = pubkey_hex(&pubkey_bytes);
            record_display(
                &tracing::Span::current(),
                fields::PUBKEY,
                TruncatedPubkey::new(pubkey_hex_str.as_str()),
            );

            let (fork_version, gvr) = decode_fork_info(r.fork_info)?;
            let slot = r.slot;
            Span::current().record("slot", slot);

            let plan = plan_sign(&PlanInput::AggregationSlot { slot, fork_version, gvr });
            let ctx = self.request_ctx(
                client_cn.clone(),
                pubkey_from_bytes(&pubkey_bytes)?,
                pubkey_bytes,
                grpc_sign_type::AGGREGATION_SLOT,
            );
            let gate = self.gate_for(|| {
                Ok(PartialSignDuty::Typed {
                    fork_info: peer_fork_info(fork_version, gvr),
                    duty: TypedDuty::AggregationSlot(slot),
                })
            })?;
            let sig = dispatch_non_slashable(
                gate.as_deref(),
                self.backend.as_ref(),
                self.metrics.as_deref(),
                &self.backend_name,
                &ctx,
                &plan,
                NonSlashableOp::SelectionProof,
            )
            .await
            .map_err(dispatch_err_to_status)?;

            tracing::info!(
                pubkey = %pubkey_hex_str,
                slot,
                client_cn = %client_cn,
                "sign_selection_proof: success"
            );
            Ok(Response::new(SignResponseV2 { signature: sig }))
        }
        .instrument(span)
        .await
    }

    // ── SignSyncCommitteeMessage ──────────────────────────────────────────────

    /// Sign a sync committee message over `beacon_block_root`.
    ///
    /// Per FR-P0-3 / NFR-1: sync messages are **not slashable** — no staging.
    ///
    /// `fork_id` does not change the signature: the domain comes from `fork_info` only, and
    /// the message is a root. DVT peers get `fork_id`, but they do not check or use it.
    /// Thus `decode_fork_info` is sufficient.
    async fn sign_sync_committee_message(
        &self,
        req: Request<SignSyncCommitteeMessageRequest>,
    ) -> Result<Response<SignResponseV2>, Status> {
        let span = trace_ctx::server_span("signer.v2.sign_sync_committee_message", req.metadata());
        async move {
            let client_cn = audit::cn::extract_client_cn(&req);
            self.authorize_client_cn(&client_cn)?;
            let r = req.into_inner();

            let pubkey_bytes = validate_pubkey(&r.pubkey)?;
            let pubkey_hex_str = pubkey_hex(&pubkey_bytes);
            record_display(
                &tracing::Span::current(),
                fields::PUBKEY,
                TruncatedPubkey::new(pubkey_hex_str.as_str()),
            );

            let (fork_version, gvr) = decode_fork_info(r.fork_info)?;
            let slot = r.slot;
            Span::current().record("slot", slot);
            let beacon_block_root = validate_root32(&r.beacon_block_root, "beacon_block_root")?;

            let plan = plan_sign(&PlanInput::SyncCommitteeMessage {
                beacon_block_root,
                fork_version,
                gvr,
            });
            let ctx = self.request_ctx(
                client_cn.clone(),
                pubkey_from_bytes(&pubkey_bytes)?,
                pubkey_bytes,
                grpc_sign_type::SYNC_COMMITTEE_MESSAGE,
            );
            let gate = self.gate_for(|| {
                Ok(PartialSignDuty::SyncCommittee {
                    fork_info: peer_fork_info(fork_version, gvr),
                    slot,
                    beacon_block_root: beacon_block_root.to_vec(),
                    fork_id: r.fork_id,
                })
            })?;
            let sig = dispatch_non_slashable(
                gate.as_deref(),
                self.backend.as_ref(),
                self.metrics.as_deref(),
                &self.backend_name,
                &ctx,
                &plan,
                NonSlashableOp::SyncCommitteeMessage,
            )
            .await
            .map_err(dispatch_err_to_status)?;

            tracing::info!(
                pubkey = %pubkey_hex_str,
                slot,
                client_cn = %client_cn,
                "sign_sync_committee_message: success"
            );
            Ok(Response::new(SignResponseV2 { signature: sig }))
        }
        .instrument(span)
        .await
    }

    // ── SignSyncAggregatorSelectionData ───────────────────────────────────────

    /// Sign a sync aggregator selection proof over `(slot, subcommittee_index)`.
    ///
    /// Per FR-P0-3 / NFR-1: not slashable — no staging.
    ///
    /// The handler does not use `fork_id`. The domain comes from `fork_info` only, and
    /// the selection data has one layout. Thus `decode_fork_info` is sufficient.
    async fn sign_sync_aggregator_selection_data(
        &self,
        req: Request<SignSyncAggregatorSelectionDataRequest>,
    ) -> Result<Response<SignResponseV2>, Status> {
        let span =
            trace_ctx::server_span("signer.v2.sign_sync_aggregator_selection_data", req.metadata());
        async move {
            let client_cn = audit::cn::extract_client_cn(&req);
            self.authorize_client_cn(&client_cn)?;
            let r = req.into_inner();

            let pubkey_bytes = validate_pubkey(&r.pubkey)?;
            let pubkey_hex_str = pubkey_hex(&pubkey_bytes);
            record_display(
                &tracing::Span::current(),
                fields::PUBKEY,
                TruncatedPubkey::new(pubkey_hex_str.as_str()),
            );

            let (fork_version, gvr) = decode_fork_info(r.fork_info)?;
            let slot = r.slot;
            Span::current().record("slot", slot);

            let plan = plan_sign(&PlanInput::SyncCommitteeSelection {
                data: SyncAggregatorSelectionData {
                    slot,
                    subcommittee_index: r.subcommittee_index,
                },
                fork_version,
                gvr,
            });
            let ctx = self.request_ctx(
                client_cn.clone(),
                pubkey_from_bytes(&pubkey_bytes)?,
                pubkey_bytes,
                grpc_sign_type::SYNC_AGGREGATOR_SELECTION_DATA,
            );
            let gate = self.gate_for(|| {
                Ok(PartialSignDuty::Typed {
                    fork_info: peer_fork_info(fork_version, gvr),
                    duty: TypedDuty::SyncSelection(SyncSelectionDuty {
                        slot,
                        subcommittee_index: r.subcommittee_index,
                    }),
                })
            })?;
            let sig = dispatch_non_slashable(
                gate.as_deref(),
                self.backend.as_ref(),
                self.metrics.as_deref(),
                &self.backend_name,
                &ctx,
                &plan,
                NonSlashableOp::SyncCommitteeSelectionProof,
            )
            .await
            .map_err(dispatch_err_to_status)?;

            tracing::info!(
                pubkey = %pubkey_hex_str,
                slot,
                subcommittee_index = r.subcommittee_index,
                client_cn = %client_cn,
                "sign_sync_aggregator_selection_data: success"
            );
            Ok(Response::new(SignResponseV2 { signature: sig }))
        }
        .instrument(span)
        .await
    }

    // ── SignContributionAndProof ───────────────────────────────────────────────

    /// Sign a `ContributionAndProof`.
    ///
    /// `contribution_ssz` is SSZ-encoded `SyncCommitteeContribution`; the server
    /// decodes it and wraps it in `ContributionAndProof { aggregator_index,
    /// contribution, selection_proof }` before signing.
    ///
    /// Per FR-P0-3 / NFR-1: not slashable — no staging.
    ///
    /// `fork_id` does not change the signature: the domain comes from `fork_info` only. The
    /// decoder checks only the range of `fork_id`, because `SyncCommitteeContribution`
    /// has one layout from Altair on. DVT peers get `fork_id` and check only its range.
    /// Thus `decode_fork_info` is sufficient.
    async fn sign_contribution_and_proof(
        &self,
        req: Request<SignContributionAndProofRequest>,
    ) -> Result<Response<SignResponseV2>, Status> {
        let span = trace_ctx::server_span("signer.v2.sign_contribution_and_proof", req.metadata());
        async move {
            let client_cn = audit::cn::extract_client_cn(&req);
            self.authorize_client_cn(&client_cn)?;
            let r = req.into_inner();

            let pubkey_bytes = validate_pubkey(&r.pubkey)?;
            let pubkey_hex_str = pubkey_hex(&pubkey_bytes);
            record_display(
                &tracing::Span::current(),
                fields::PUBKEY,
                TruncatedPubkey::new(pubkey_hex_str.as_str()),
            );

            let (fork_version, gvr) = decode_fork_info(r.fork_info)?;
            let contribution = decode_sync_committee_contribution(&r.contribution_ssz, r.fork_id)?;
            let slot = contribution.slot;
            Span::current().record("slot", slot);

            let selection_proof = validate_selection_proof(&r.selection_proof)?;
            let cap = ContributionAndProof {
                aggregator_index: r.aggregator_index,
                contribution,
                selection_proof,
            };
            let object_root = cap.tree_hash_root().0;
            let plan =
                plan_sign(&PlanInput::ContributionAndProof { object_root, fork_version, gvr });

            let ctx = self.request_ctx(
                client_cn.clone(),
                pubkey_from_bytes(&pubkey_bytes)?,
                pubkey_bytes,
                grpc_sign_type::CONTRIBUTION_AND_PROOF,
            );
            let gate = self.gate_for(|| {
                Ok(PartialSignDuty::Root {
                    fork_info: peer_fork_info(fork_version, gvr),
                    object_root: object_root.to_vec(),
                    duty: Duty::ContributionAndProof as i32,
                    fork_id: r.fork_id,
                })
            })?;
            let sig = dispatch_non_slashable(
                gate.as_deref(),
                self.backend.as_ref(),
                self.metrics.as_deref(),
                &self.backend_name,
                &ctx,
                &plan,
                NonSlashableOp::ContributionAndProof,
            )
            .await
            .map_err(dispatch_err_to_status)?;

            tracing::info!(
                pubkey = %pubkey_hex_str,
                slot,
                aggregator_index = r.aggregator_index,
                client_cn = %client_cn,
                "sign_contribution_and_proof: success"
            );
            Ok(Response::new(SignResponseV2 { signature: sig }))
        }
        .instrument(span)
        .await
    }

    // ── SignBuilderRegistration ────────────────────────────────────────────────
    //
    // domain = DOMAIN_APPLICATION_BUILDER + network genesis fork version + ZERO_HASH.
    // Network genesis comes from server config (NetworkPreset); request field if
    // present must match. Not slashable.
    async fn sign_builder_registration(
        &self,
        req: Request<SignBuilderRegistrationRequest>,
    ) -> Result<Response<SignResponseV2>, Status> {
        let span = trace_ctx::server_span("signer.v2.sign_builder_registration", req.metadata());
        async move {
            let client_cn = audit::cn::extract_client_cn(&req);
            self.authorize_client_cn(&client_cn)?;
            let r = req.into_inner();

            let pubkey_bytes = validate_pubkey(&r.pubkey)?;
            let pubkey_hex_str = pubkey_hex(&pubkey_bytes);
            record_display(
                &tracing::Span::current(),
                fields::PUBKEY,
                TruncatedPubkey::new(pubkey_hex_str.as_str()),
            );

            let fee_recipient: [u8; 20] = r.fee_recipient.as_slice().try_into().map_err(|_| {
                Status::invalid_argument(format!(
                    "fee_recipient must be 20 bytes, got {}",
                    r.fee_recipient.len()
                ))
            })?;

            let registration = ValidatorRegistrationV1 {
                fee_recipient,
                gas_limit: r.gas_limit,
                timestamp: r.timestamp,
                pubkey: pubkey_bytes,
            };

            // Sole source: server network config. Non-empty request must match.
            let genesis_fork_version =
                self.resolve_builder_genesis_fork_version(&r.genesis_fork_version)?;
            let plan = plan_builder_registration(&registration, genesis_fork_version);

            let ctx = self.request_ctx(
                client_cn,
                pubkey_from_bytes(&pubkey_bytes)?,
                pubkey_bytes,
                grpc_sign_type::BUILDER_REGISTRATION,
            );
            let gate = self.gate_for(|| {
                Ok(PartialSignDuty::Typed {
                    fork_info: peer_fork_info(genesis_fork_version, [0; 32]),
                    duty: TypedDuty::BuilderRegistration(BuilderRegistrationDuty {
                        fee_recipient: fee_recipient.to_vec(),
                        gas_limit: r.gas_limit,
                        timestamp: r.timestamp,
                    }),
                })
            })?;
            let sig = dispatch_non_slashable(
                gate.as_deref(),
                self.backend.as_ref(),
                self.metrics.as_deref(),
                &self.backend_name,
                &ctx,
                &plan,
                NonSlashableOp::BuilderRegistration,
            )
            .await
            .map_err(dispatch_err_to_status)?;

            tracing::info!(
                pubkey = %pubkey_hex_str,
                "sign_builder_registration: success"
            );
            Ok(Response::new(SignResponseV2 { signature: sig }))
        }
        .instrument(span)
        .await
    }

    // ── SignVoluntaryExit ──────────────────────────────────────────────────────

    /// Sign a `VoluntaryExit`. Not slashable.
    ///
    /// EIP-7044: the caller gives a `current_version` capped at Capella, thus `fork_id`
    /// can be a later fork than `fork_info`. `decode_block_fork_info` would refuse a
    /// valid exit. The handler does not use `fork_id`: the domain comes from `fork_info`
    /// only.
    async fn sign_voluntary_exit(
        &self,
        req: Request<SignVoluntaryExitRequest>,
    ) -> Result<Response<SignResponseV2>, Status> {
        let span = trace_ctx::server_span("signer.v2.sign_voluntary_exit", req.metadata());
        async move {
            let client_cn = audit::cn::extract_client_cn(&req);
            self.authorize_client_cn(&client_cn)?;
            let r = req.into_inner();

            let pubkey_bytes = validate_pubkey(&r.pubkey)?;
            let pubkey_hex_str = pubkey_hex(&pubkey_bytes);
            record_display(
                &tracing::Span::current(),
                fields::PUBKEY,
                TruncatedPubkey::new(pubkey_hex_str.as_str()),
            );

            let (fork_version, gvr) = decode_fork_info(r.fork_info)?;
            let epoch = r.epoch;
            let validator_index = r.validator_index;
            Span::current().record("epoch", epoch);
            Span::current().record("validator_index", validator_index);

            let exit = VoluntaryExit { epoch, validator_index };
            let plan = plan_voluntary_exit(&exit, fork_version, gvr);

            let ctx = self.request_ctx(
                client_cn,
                pubkey_from_bytes(&pubkey_bytes)?,
                pubkey_bytes,
                grpc_sign_type::VOLUNTARY_EXIT,
            );
            let gate = self.gate_for(|| {
                Ok(PartialSignDuty::Typed {
                    fork_info: peer_fork_info(fork_version, gvr),
                    duty: TypedDuty::VoluntaryExit(VoluntaryExitDuty {
                        epoch: exit.epoch,
                        validator_index: exit.validator_index,
                    }),
                })
            })?;
            let sig = dispatch_non_slashable(
                gate.as_deref(),
                self.backend.as_ref(),
                self.metrics.as_deref(),
                &self.backend_name,
                &ctx,
                &plan,
                NonSlashableOp::VoluntaryExit,
            )
            .await
            .map_err(dispatch_err_to_status)?;

            tracing::info!(
                pubkey = %pubkey_hex_str,
                epoch,
                validator_index,
                "sign_voluntary_exit: success"
            );
            Ok(Response::new(SignResponseV2 { signature: sig }))
        }
        .instrument(span)
        .await
    }

    // ── SignBlockHeader (Gloas-safe slashable block) ──────────────────────────
    //
    // Hashes the 5-leaf header and takes `slot` from the same message. Transport
    // fork identity uses `ForkName::try_from` (accepts 7); SSZ `validate_fork_id`
    // is not on this path.

    #[allow(clippy::result_large_err)]
    async fn sign_block_header(
        &self,
        req: Request<SignBlockHeaderRequest>,
    ) -> Result<Response<SignResponseV2>, Status> {
        let span = trace_ctx::server_span("signer.v2.sign_block_header", req.metadata());
        async move {
            let client_cn = audit::cn::extract_client_cn(&req);
            self.authorize_client_cn(&client_cn)?;
            let r = req.into_inner();

            let pubkey_bytes = validate_pubkey(&r.pubkey)?;
            let pubkey_hex_str = pubkey_hex(&pubkey_bytes);
            record_display(
                &tracing::Span::current(),
                fields::PUBKEY,
                TruncatedPubkey::new(pubkey_hex_str.as_str()),
            );

            validate_transport_fork_id(r.fork_id)?;
            let (fork_version, gvr) = decode_block_fork_info(r.fork_info, r.fork_id)?;
            let header = decode_beacon_block_header(r.header)?;
            let slot = header.slot;
            Span::current().record("slot", slot);

            let object_root = header.tree_hash_root().0;
            let plan = plan_sign(&PlanInput::Block { object_root, slot, fork_version, gvr });

            let ctx = self.request_ctx(
                client_cn.clone(),
                pubkey_from_bytes(&pubkey_bytes)?,
                pubkey_bytes,
                grpc_sign_type::BEACON_BLOCK,
            );
            let gate = self.slashable_gate_for(|| {
                Ok(header_duty(&header, peer_fork_info(fork_version, gvr), r.fork_id))
            })?;
            let sig =
                dispatch_slashable(&gate, self.metrics.as_deref(), &self.backend_name, &ctx, &plan)
                    .await
                    .map_err(dispatch_err_to_status)?;

            tracing::info!(
                pubkey = %pubkey_hex_str,
                slot,
                client_cn = %client_cn,
                "sign_block_header: success"
            );
            Ok(Response::new(SignResponseV2 { signature: sig }))
        }
        .instrument(span)
        .await
    }

    // ── SignRoot (Gloas-safe non-slashable duties) ────────────────────────────

    /// Sign the object root of a non-slashable duty that the caller hashed.
    ///
    /// `fork_id` does not change the signature: the handler checks only its range. The
    /// domain comes from `fork_info`, or from the genesis fork version for a builder
    /// request. DVT peers get `fork_id` and check only its range. Thus
    /// `decode_fork_info` is sufficient.
    #[allow(clippy::result_large_err)]
    async fn sign_root(
        &self,
        req: Request<SignRootRequest>,
    ) -> Result<Response<SignResponseV2>, Status> {
        let span = trace_ctx::server_span("signer.v2.sign_root", req.metadata());
        async move {
            let client_cn = audit::cn::extract_client_cn(&req);
            self.authorize_client_cn(&client_cn)?;
            let r = req.into_inner();

            let pubkey_bytes = validate_pubkey(&r.pubkey)?;
            let pubkey_hex_str = pubkey_hex(&pubkey_bytes);
            record_display(
                &tracing::Span::current(),
                fields::PUBKEY,
                TruncatedPubkey::new(pubkey_hex_str.as_str()),
            );
            Span::current().record("duty", r.duty);

            validate_transport_fork_id(r.fork_id)?;
            let (fork_version, gvr) = decode_fork_info(r.fork_info)?;
            let object_root = validate_root32(&r.object_root, "object_root")?;
            let planned =
                root_duty_plan(r.duty, object_root, fork_version, gvr, self.genesis_fork_version)?;
            let plan = plan_sign(&planned.input);

            let ctx = self.request_ctx(
                client_cn.clone(),
                pubkey_from_bytes(&pubkey_bytes)?,
                pubkey_bytes,
                planned.rpc_type,
            );
            let gate = self.gate_for(|| {
                if r.duty == Duty::ProposerPreferences as i32 {
                    let duty = r.proposer_preferences.ok_or(
                        "a signer with DVT peers needs the proposer_preferences fields: update rvc",
                    )?;
                    let preferences = decode_proposer_preferences(&duty)
                        .map_err(|status| status.message().to_string())?;
                    if preferences.tree_hash_root().0 != object_root {
                        return Err("object_root is not the root of proposer_preferences".into());
                    }
                    return Ok(PartialSignDuty::Typed {
                        fork_info: peer_fork_info(fork_version, gvr),
                        duty: TypedDuty::ProposerPreferences(duty),
                    });
                }
                Ok(PartialSignDuty::Root {
                    fork_info: peer_fork_info(fork_version, gvr),
                    object_root: object_root.to_vec(),
                    duty: r.duty,
                    fork_id: r.fork_id,
                })
            })?;
            let sig = dispatch_non_slashable(
                gate.as_deref(),
                self.backend.as_ref(),
                self.metrics.as_deref(),
                &self.backend_name,
                &ctx,
                &plan,
                planned.op,
            )
            .await
            .map_err(dispatch_err_to_status)?;

            tracing::info!(
                pubkey = %pubkey_hex_str,
                duty = r.duty,
                client_cn = %client_cn,
                "sign_root: success"
            );
            Ok(Response::new(SignResponseV2 { signature: sig }))
        }
        .instrument(span)
        .await
    }

    async fn list_public_keys(
        &self,
        _request: Request<ListPublicKeysRequestV2>,
    ) -> Result<Response<ListPublicKeysResponseV2>, Status> {
        let pubkeys = self.backend.public_keys().into_iter().map(|pk| pk.to_vec()).collect();
        Ok(Response::new(ListPublicKeysResponseV2 { pubkeys }))
    }

    async fn get_status(
        &self,
        _request: Request<GetStatusRequestV2>,
    ) -> Result<Response<GetStatusResponseV2>, Status> {
        let key_count = self.backend.public_keys().len() as u32;
        Ok(Response::new(GetStatusResponseV2 {
            ready: true,
            backend: self.backend_name.clone(),
            key_count,
        }))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Unit tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::SigningBackendError;
    use async_trait::async_trait;
    use std::sync::Arc;

    #[test]
    fn test_validate_selection_proof_accepts_96_bytes() {
        let buf = [0u8; 96];
        let result = validate_selection_proof(&buf).expect("96 bytes should pass");
        assert_eq!(result.len(), 96);
    }

    #[test]
    fn test_validate_selection_proof_rejects_short() {
        let err = validate_selection_proof(&[0u8; 95]).expect_err("95 bytes must fail");
        assert!(err.message().contains("96 bytes"), "msg: {}", err.message());
        assert!(err.message().contains("95"));
    }

    #[test]
    fn test_validate_selection_proof_rejects_long() {
        let err = validate_selection_proof(&[0u8; 97]).expect_err("97 bytes must fail");
        assert!(err.message().contains("96 bytes"), "msg: {}", err.message());
    }

    #[test]
    fn test_validate_selection_proof_rejects_empty() {
        let err = validate_selection_proof(&[]).expect_err("empty must fail");
        assert!(err.message().contains("96 bytes"));
    }

    // ── Test backend — real BLS signing ──────────────────────────────────────
    //
    // The gate validates pubkeys as BLS points and reconstructs `Signature` from
    // the backend's raw [u8; 96] output.  `MockBackend` must therefore:
    // (a) store real `SecretKey` instances, not arbitrary [u8; 48] values; and
    // (b) produce valid BLS signatures so that `Signature::from_bytes` succeeds.
    //
    // `test_pubkey()` generates a deterministic BLS keypair for unit tests.

    use crypto::{KeyManager, SecretKey};

    /// Generate a deterministic BLS `SecretKey` / pubkey pair for unit tests.
    fn test_secret_key() -> SecretKey {
        use crypto::eip2333::derive_master_sk;
        let seed = [0x11u8; 32];
        derive_master_sk(&seed).expect("derive master sk")
    }

    /// Return the raw 48-byte pubkey for `test_secret_key()`.
    fn test_pubkey_bytes() -> [u8; 48] {
        test_secret_key().public_key().to_bytes()
    }

    struct MockBackend {
        km: Arc<KeyManager>,
    }

    impl MockBackend {
        /// Create a backend pre-loaded with `test_secret_key()`.
        fn with_test_key() -> Self {
            let sk = test_secret_key();
            let mut km = KeyManager::new();
            km.insert(sk);
            Self { km: Arc::new(km) }
        }

        /// Create a backend with no keys.
        fn empty() -> Self {
            Self { km: Arc::new(KeyManager::new()) }
        }
    }

    #[async_trait]
    impl SigningBackend for MockBackend {
        async fn sign(
            &self,
            signing_root: &[u8; 32],
            pubkey: &[u8; 48],
        ) -> Result<[u8; 96], SigningBackendError> {
            let pk = crypto::PublicKey::from_bytes(pubkey)
                .map_err(|_| SigningBackendError::KeyNotFound(*pubkey))?;
            let sk =
                self.km.get_secret_key(&pk).ok_or(SigningBackendError::KeyNotFound(*pubkey))?;
            Ok(sk.sign(signing_root).to_bytes())
        }

        fn public_keys(&self) -> Vec<[u8; 48]> {
            self.km.list_public_keys().iter().map(|pk| pk.to_bytes()).collect()
        }
    }

    fn make_service(backend: MockBackend) -> SignerServiceImpl {
        SignerServiceImpl::new(Arc::new(backend), "basic".to_string())
    }

    fn make_service_v2(backend: MockBackend) -> SignerServiceImpl {
        // In-memory: avoids SEC-3 CorruptOrEmpty on 0-byte NamedTempFile paths.
        let db = Arc::new(slashing::SlashingDb::open_in_memory().unwrap());
        SignerServiceImpl::new_v2(
            Arc::new(backend),
            "basic".to_string(),
            db,
            crate::metrics::gate_metrics_for_test(),
        )
    }

    fn make_service_v2_with_db(
        backend: MockBackend,
    ) -> (SignerServiceImpl, Arc<slashing::SlashingDb>) {
        let db = Arc::new(slashing::SlashingDb::open_in_memory().unwrap());
        let svc = SignerServiceImpl::new_v2(
            Arc::new(backend),
            "basic".to_string(),
            Arc::clone(&db),
            crate::metrics::gate_metrics_for_test(),
        );
        (svc, db)
    }

    struct CountingBackend {
        inner: MockBackend,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl SigningBackend for CountingBackend {
        async fn sign(
            &self,
            signing_root: &[u8; 32],
            pubkey: &[u8; 48],
        ) -> Result<[u8; 96], SigningBackendError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.sign(signing_root, pubkey).await
        }

        fn public_keys(&self) -> Vec<[u8; 48]> {
            self.inner.public_keys()
        }
    }

    fn make_counting_service() -> (SignerServiceImpl, Arc<std::sync::atomic::AtomicUsize>) {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let backend =
            CountingBackend { inner: MockBackend::with_test_key(), calls: Arc::clone(&calls) };
        (make_service_v2_from_backend(Arc::new(backend)), calls)
    }

    fn make_service_v2_from_backend(backend: Arc<dyn SigningBackend>) -> SignerServiceImpl {
        let db = Arc::new(slashing::SlashingDb::open_in_memory().unwrap());
        SignerServiceImpl::new_v2(
            backend,
            "basic".to_string(),
            db,
            crate::metrics::gate_metrics_for_test(),
        )
    }

    fn sample_header(slot: u64) -> crate::proto::signer_v2::BeaconBlockHeader {
        crate::proto::signer_v2::BeaconBlockHeader {
            slot,
            proposer_index: 1,
            parent_root: vec![0x11; 32],
            state_root: vec![0x22; 32],
            body_root: vec![0x33; 32],
        }
    }

    fn gloas_fork_info() -> crate::proto::signer_v2::ForkInfo {
        crate::proto::signer_v2::ForkInfo {
            previous_version: vec![0x07, 0x00, 0x00, 0x00],
            current_version: vec![0x07, 0x00, 0x00, 0x01],
            epoch: 0,
            genesis_validators_root: vec![0x00; 32],
        }
    }

    fn sample_block_ssz(slot: u64) -> Vec<u8> {
        use eth_types::{encode_beacon_block_ssz, BeaconBlock};
        let block = BeaconBlock {
            slot,
            proposer_index: 1,
            parent_root: [0x11; 32],
            state_root: [0x22; 32],
            body: eth_types::external_vector_deneb_body().as_ssz_bytes(),
        };
        encode_beacon_block_ssz(&block, 4)
    }

    fn sample_fork_info() -> crate::proto::signer_v2::ForkInfo {
        crate::proto::signer_v2::ForkInfo {
            previous_version: vec![0x04, 0x00, 0x00, 0x00],
            current_version: vec![0x04, 0x00, 0x00, 0x00],
            epoch: 0,
            genesis_validators_root: vec![0x00; 32],
        }
    }

    // --- V2 tests ---
    // These tests use `test_pubkey_bytes()` / `MockBackend::with_test_key()` so
    // the gate's BLS pubkey validation and `Signature::from_bytes` succeed.
    // RF2-17: v1 Unimplemented unit tests deleted with the dead v1 trait impl.
    // Raw-root guard: `tests/raw_root_rejected.rs` greps generated signer.v2.rs.

    #[tokio::test]
    async fn test_v2_sign_beacon_block_happy_path() {
        let pubkey = test_pubkey_bytes();
        let svc = make_service_v2(MockBackend::with_test_key());

        let req = Request::new(SignBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });
        let resp = svc.sign_beacon_block(req).await.unwrap();
        assert_eq!(resp.into_inner().signature.len(), 96);
    }

    /// `fork_id` 4 is Deneb, 5 Electra, 6 Fulu. A body in another fork's layout,
    /// a fork with no layout, and an unknown fork are rejected.
    #[tokio::test]
    async fn sign_block_decodes_the_body_with_the_layout_of_its_fork_id() {
        use eth_types::{encode_beacon_block_ssz, encode_blinded_beacon_block_ssz};
        let deneb = (
            encode_beacon_block_ssz(&eth_types::external_vector_deneb_block(), 4),
            encode_blinded_beacon_block_ssz(&eth_types::external_vector_deneb_blinded_block(), 4),
        );
        let electra = (
            encode_beacon_block_ssz(&eth_types::external_vector_electra_block(), 5),
            encode_blinded_beacon_block_ssz(&eth_types::external_vector_electra_blinded_block(), 5),
        );
        for (fork_id, (block_ssz, blinded_ssz), signs) in [
            (4, &deneb, true),
            (5, &electra, true),
            (6, &electra, true),
            (4, &electra, false),
            (5, &deneb, false),
            (6, &deneb, false),
            (3, &deneb, false),
            (3, &electra, false),
            (7, &electra, false),
            (8, &electra, false),
        ] {
            let full = make_service_v2(MockBackend::with_test_key())
                .sign_beacon_block(Request::new(SignBeaconBlockRequest {
                    pubkey: test_pubkey_bytes().to_vec(),
                    fork_info: Some(sample_fork_info()),
                    block_ssz: block_ssz.clone(),
                    fork_id,
                }))
                .await;
            let blinded = make_service_v2(MockBackend::with_test_key())
                .sign_blinded_beacon_block(Request::new(SignBlindedBeaconBlockRequest {
                    pubkey: test_pubkey_bytes().to_vec(),
                    fork_info: Some(sample_fork_info()),
                    block_ssz: blinded_ssz.clone(),
                    fork_id,
                }))
                .await;
            let want = if signs { None } else { Some(tonic::Code::InvalidArgument) };
            assert_eq!(full.err().map(|e| e.code()), want, "full block, fork_id {fork_id}");
            assert_eq!(blinded.err().map(|e| e.code()), want, "blinded block, fork_id {fork_id}");
        }
    }

    /// A network that the preset table names has one fork for each of its
    /// versions. The server cannot know the versions of other networks.
    #[tokio::test]
    async fn block_sign_rejects_a_fork_id_of_another_fork_than_current_version() {
        use eth_types::{encode_beacon_block_ssz, encode_blinded_beacon_block_ssz};
        let mainnet = eth_types::NetworkPreset::mainnet().genesis_validators_root;
        let devnet = [0xab; 32];
        for (gvr, version, fork_id, signs) in [
            (mainnet, [4, 0, 0, 0], 4, true),
            (mainnet, [5, 0, 0, 0], 5, true),
            (mainnet, [6, 0, 0, 0], 6, true),
            (mainnet, [4, 0, 0, 0], 5, false),
            (mainnet, [3, 0, 0, 0], 4, false),
            (mainnet, [5, 0, 0, 0], 6, false),
            (mainnet, [6, 0, 0, 0], 5, false),
            // Not a mainnet version: a shadow fork keeps the root.
            (mainnet, [0x10, 0, 0, 0x38], 5, true),
            (devnet, [4, 0, 0, 0], 5, true),
            (devnet, [0x60, 0, 0, 0x38], 4, true),
        ] {
            let (block, blinded) = if fork_id == 4 {
                (
                    eth_types::external_vector_deneb_block(),
                    eth_types::external_vector_deneb_blinded_block(),
                )
            } else {
                (
                    eth_types::external_vector_electra_block(),
                    eth_types::external_vector_electra_blinded_block(),
                )
            };
            let fork_info = Some(crate::proto::signer_v2::ForkInfo {
                previous_version: version.to_vec(),
                current_version: version.to_vec(),
                epoch: 0,
                genesis_validators_root: gvr.to_vec(),
            });
            let pubkey = test_pubkey_bytes().to_vec();
            let service = || {
                let db = Arc::new(slashing::SlashingDb::open_in_memory().unwrap());
                let backend = Arc::new(MockBackend::with_test_key());
                let svc = SignerServiceImpl::new_v2(
                    backend,
                    "basic".to_string(),
                    Arc::clone(&db),
                    crate::metrics::gate_metrics_for_test(),
                );
                (svc, db)
            };
            let (full_svc, full_db) = service();
            let full = full_svc
                .sign_beacon_block(Request::new(SignBeaconBlockRequest {
                    pubkey: pubkey.clone(),
                    fork_info: fork_info.clone(),
                    block_ssz: encode_beacon_block_ssz(&block, fork_id),
                    fork_id,
                }))
                .await;
            let (blinded_svc, blinded_db) = service();
            let blinded = blinded_svc
                .sign_blinded_beacon_block(Request::new(SignBlindedBeaconBlockRequest {
                    pubkey: pubkey.clone(),
                    fork_info: fork_info.clone(),
                    block_ssz: encode_blinded_beacon_block_ssz(&blinded, fork_id),
                    fork_id,
                }))
                .await;
            let (header_svc, header_db) = service();
            let header = header_svc
                .sign_block_header(Request::new(SignBlockHeaderRequest {
                    pubkey: pubkey.clone(),
                    fork_info,
                    header: Some(crate::proto::signer_v2::BeaconBlockHeader {
                        slot: 1,
                        proposer_index: 1,
                        parent_root: vec![0x11; 32],
                        state_root: vec![0x22; 32],
                        body_root: vec![0x33; 32],
                    }),
                    fork_id,
                }))
                .await;
            let pubkey_hex = format!("0x{}", hex::encode(&pubkey));
            let want = if signs { None } else { Some(tonic::Code::InvalidArgument) };
            for (rpc, result, db) in [
                ("full", full, full_db),
                ("blinded", blinded, blinded_db),
                ("header", header, header_db),
            ] {
                let case = format!("{rpc}, version {version:02x?}, fork_id {fork_id}");
                assert_eq!(result.err().map(|e| e.code()), want, "{case}");
                let rows = db.get_blocks(&pubkey_hex).unwrap().len();
                assert_eq!(rows, usize::from(signs), "slashing rows: {case}");
            }
        }
    }

    /// The non-block handlers take the domain from `fork_info` only. A `fork_id`
    /// that disagrees with the mainnet Deneb `current_version` must give the
    /// same signature as the `fork_id` that agrees with it.
    #[tokio::test]
    async fn non_block_handlers_sign_the_same_message_for_each_fork_id() {
        use crate::proto::signer_v2::{AttestationData, Checkpoint, Duty};
        use eth_types::{encode_sync_committee_contribution_ssz, SyncCommitteeContribution};

        async fn signatures(fork_id: u32) -> Vec<(&'static str, Vec<u8>)> {
            let pubkey = test_pubkey_bytes().to_vec();
            let fork_info = Some(crate::proto::signer_v2::ForkInfo {
                previous_version: vec![4, 0, 0, 0],
                current_version: vec![4, 0, 0, 0],
                epoch: 0,
                genesis_validators_root: eth_types::NetworkPreset::mainnet()
                    .genesis_validators_root
                    .to_vec(),
            });
            let svc = || make_service_v2(MockBackend::with_test_key());
            let contribution = SyncCommitteeContribution {
                slot: 700,
                beacon_block_root: [0xbb; 32],
                subcommittee_index: 2,
                aggregation_bits: vec![0xff; 16],
                signature: vec![0xcc; 96],
            };
            // The same Deneb bytes for each fork_id: a decoder that reads them by
            // fork_id must change the signature.
            let contribution_ssz = encode_sync_committee_contribution_ssz(&contribution, 4);
            let results = [
                (
                    "randao_reveal",
                    svc()
                        .sign_randao_reveal(Request::new(SignRandaoRevealRequest {
                            pubkey: pubkey.clone(),
                            fork_info: fork_info.clone(),
                            epoch: 10,
                            fork_id,
                        }))
                        .await,
                ),
                (
                    "attestation_data",
                    svc()
                        .sign_attestation_data(Request::new(SignAttestationDataRequest {
                            pubkey: pubkey.clone(),
                            fork_info: fork_info.clone(),
                            data: Some(AttestationData {
                                slot: 320,
                                index: 0,
                                beacon_block_root: vec![0x33; 32],
                                source: Some(Checkpoint { epoch: 9, root: vec![0x44; 32] }),
                                target: Some(Checkpoint { epoch: 10, root: vec![0x55; 32] }),
                            }),
                            fork_id,
                        }))
                        .await,
                ),
                (
                    "selection_proof",
                    svc()
                        .sign_selection_proof(Request::new(SignSelectionProofRequest {
                            pubkey: pubkey.clone(),
                            fork_info: fork_info.clone(),
                            slot: 650,
                        }))
                        .await,
                ),
                (
                    "sync_committee_message",
                    svc()
                        .sign_sync_committee_message(Request::new(
                            SignSyncCommitteeMessageRequest {
                                pubkey: pubkey.clone(),
                                fork_info: fork_info.clone(),
                                slot: 500,
                                beacon_block_root: vec![0xbb; 32],
                                fork_id,
                            },
                        ))
                        .await,
                ),
                (
                    "sync_aggregator_selection_data",
                    svc()
                        .sign_sync_aggregator_selection_data(Request::new(
                            SignSyncAggregatorSelectionDataRequest {
                                pubkey: pubkey.clone(),
                                fork_info: fork_info.clone(),
                                slot: 600,
                                subcommittee_index: 3,
                                fork_id,
                            },
                        ))
                        .await,
                ),
                (
                    "contribution_and_proof",
                    svc()
                        .sign_contribution_and_proof(Request::new(
                            SignContributionAndProofRequest {
                                pubkey: pubkey.clone(),
                                fork_info: fork_info.clone(),
                                aggregator_index: 42,
                                contribution_ssz: contribution_ssz.clone(),
                                selection_proof: vec![0xcc; 96],
                                fork_id,
                            },
                        ))
                        .await,
                ),
                (
                    "voluntary_exit",
                    svc()
                        .sign_voluntary_exit(Request::new(SignVoluntaryExitRequest {
                            pubkey: pubkey.clone(),
                            fork_info: fork_info.clone(),
                            epoch: 100,
                            validator_index: 7,
                            fork_id,
                        }))
                        .await,
                ),
                (
                    "sign_root",
                    svc()
                        .sign_root(Request::new(SignRootRequest {
                            pubkey: pubkey.clone(),
                            fork_info: fork_info.clone(),
                            object_root: vec![0x11; 32],
                            duty: Duty::ContributionAndProof as i32,
                            fork_id,
                            proposer_preferences: None,
                        }))
                        .await,
                ),
            ];
            results
                .into_iter()
                .map(|(rpc, result)| {
                    let signature = result
                        .unwrap_or_else(|e| panic!("{rpc}, fork_id {fork_id}: {e}"))
                        .into_inner()
                        .signature;
                    (rpc, signature)
                })
                .collect()
        }

        let agreeing = signatures(4).await;
        assert_eq!(agreeing.len(), 8);
        for fork_id in [5, 6] {
            let differing: Vec<_> = agreeing
                .iter()
                .zip(signatures(fork_id).await)
                .filter(|((_, want), (_, got))| want != got)
                .map(|((rpc, _), _)| *rpc)
                .collect();
            assert!(
                differing.is_empty(),
                "fork_id {fork_id} changes the signature of {differing:?}"
            );
        }
    }

    /// EIP-7044: a mainnet exit signs under the Capella version in each later fork,
    /// Gloas included.
    #[tokio::test]
    async fn voluntary_exit_signs_a_capella_version_under_a_later_fork_id() {
        #[allow(clippy::result_large_err)]
        async fn exit(fork_id: u32) -> Result<Response<SignResponseV2>, Status> {
            make_service_v2(MockBackend::with_test_key())
                .sign_voluntary_exit(Request::new(SignVoluntaryExitRequest {
                    pubkey: test_pubkey_bytes().to_vec(),
                    fork_info: Some(crate::proto::signer_v2::ForkInfo {
                        previous_version: vec![2, 0, 0, 0],
                        current_version: vec![3, 0, 0, 0],
                        epoch: 194_048,
                        genesis_validators_root: eth_types::NetworkPreset::mainnet()
                            .genesis_validators_root
                            .to_vec(),
                    }),
                    epoch: 400_000,
                    validator_index: 7,
                    fork_id,
                }))
                .await
        }
        let capella = exit(3).await.expect("Capella exit").into_inner().signature;
        for fork_id in [4, 5, 6, 7] {
            let later = exit(fork_id).await.map(|r| r.into_inner().signature);
            assert_eq!(later.ok(), Some(capella.clone()), "fork_id {fork_id}");
        }
    }

    #[tokio::test]
    async fn test_v2_sign_beacon_block_missing_fork_info() {
        let pubkey = test_pubkey_bytes();
        let svc = make_service_v2(MockBackend::with_test_key());

        let req = Request::new(SignBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: None,
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });
        let err = svc.sign_beacon_block(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn test_v2_sign_beacon_block_bad_pubkey_length() {
        let svc = make_service_v2(MockBackend::empty());

        let req = Request::new(SignBeaconBlockRequest {
            pubkey: vec![1u8; 32], // wrong length — caught before BLS validation
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });
        let err = svc.sign_beacon_block(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn test_v2_sign_beacon_block_unknown_key_returns_not_found() {
        let db = Arc::new(slashing::SlashingDb::open_in_memory().unwrap());
        // Empty backend: sign will fail with KeyNotFound.
        let svc = SignerServiceImpl::new_v2(
            Arc::new(MockBackend::empty()),
            "basic".to_string(),
            Arc::clone(&db),
            crate::metrics::gate_metrics_for_test(),
        );

        // Use a valid BLS pubkey so it passes gate validation.
        let pubkey = test_pubkey_bytes();
        let req = Request::new(SignBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });
        let err = svc.sign_beacon_block(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        // Critical: signer failure must NOT leave a phantom row (M-1 fix, A15).
        let pubkey_hex = format!("0x{}", hex::encode(pubkey));
        let blocks = db.get_blocks(&pubkey_hex).expect("get_blocks");
        assert!(
            blocks.is_empty(),
            "signer failure must not commit a slashing row (stage→sign→commit A15)"
        );
    }

    #[tokio::test]
    async fn test_v2_sign_beacon_block_double_proposal_rejected() {
        let pubkey = test_pubkey_bytes();
        let svc = make_service_v2(MockBackend::with_test_key());

        // First sign
        let req1 = Request::new(SignBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(100),
            fork_id: 4,
        });
        svc.sign_beacon_block(req1).await.unwrap();

        // Second sign — different block body → different signing root
        let mut different_ssz = sample_block_ssz(100);
        for b in &mut different_ssz[16..48] {
            *b ^= 0xFF;
        }
        let req2 = Request::new(SignBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: different_ssz,
            fork_id: 4,
        });
        let err = svc.sign_beacon_block(req2).await.unwrap_err();
        assert!(
            err.code() == tonic::Code::FailedPrecondition || err.code() == tonic::Code::Aborted,
            "expected slashing rejection, got {:?}",
            err.code()
        );
    }

    #[tokio::test]
    async fn test_v2_sign_randao_reveal_happy_path() {
        let pubkey = test_pubkey_bytes();
        let svc = make_service_v2(MockBackend::with_test_key());

        let req = Request::new(SignRandaoRevealRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            epoch: 10,
            fork_id: 4,
        });
        let resp = svc.sign_randao_reveal(req).await.unwrap();
        assert_eq!(resp.into_inner().signature.len(), 96);
    }

    #[tokio::test]
    async fn test_v2_sign_randao_same_epoch_twice_both_succeed() {
        let pubkey = test_pubkey_bytes();
        let svc = make_service_v2(MockBackend::with_test_key());

        for _ in 0..2 {
            let req = Request::new(SignRandaoRevealRequest {
                pubkey: pubkey.to_vec(),
                fork_info: Some(sample_fork_info()),
                epoch: 50,
                fork_id: 4,
            });
            svc.sign_randao_reveal(req).await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_v2_sign_blinded_beacon_block_happy_path() {
        use eth_types::{encode_blinded_beacon_block_ssz, BlindedBeaconBlock};
        let pubkey = test_pubkey_bytes();
        let svc = make_service_v2(MockBackend::with_test_key());

        let blinded = BlindedBeaconBlock {
            slot: 200,
            proposer_index: 1,
            parent_root: [0x33; 32],
            state_root: [0x44; 32],
            body: eth_types::external_vector_blinded_deneb_body().as_ssz_bytes(),
        };
        let ssz = encode_blinded_beacon_block_ssz(&blinded, 4);

        let req = Request::new(SignBlindedBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: ssz,
            fork_id: 4,
        });
        let resp = svc.sign_blinded_beacon_block(req).await.unwrap();
        assert_eq!(resp.into_inner().signature.len(), 96);
    }

    #[tokio::test]
    async fn test_v2_sign_beacon_block_no_db_returns_internal() {
        // No gate (no DB): gate validation returns Internal before BLS validation.
        let pubkey = test_pubkey_bytes();
        let svc = make_service(MockBackend::with_test_key()); // no DB, no gate

        let req = Request::new(SignBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });
        let err = svc.sign_beacon_block(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);
    }

    // --- BUG-001 regression: non-slashable ops work without a slashing DB ---

    /// BUG-001 regression: `sign_randao_reveal` (a non-slashable operation) on a
    /// service with no slashing DB (`SignerServiceImpl::new`, i.e.
    /// `--disable-slashing-protection` mode) must return a 96-byte signature, NOT
    /// `Internal`.  Pre-fix, every non-slashable handler called `require_gate()?`
    /// which returned `Internal` when `gate.is_none()`.
    #[tokio::test]
    async fn test_v2_sign_randao_no_db_returns_signature() {
        let pubkey = test_pubkey_bytes();
        // `make_service` uses `SignerServiceImpl::new` — no DB, no gate.
        let svc = make_service(MockBackend::with_test_key());

        let req = Request::new(SignRandaoRevealRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            epoch: 5,
            fork_id: 4,
        });
        // Must succeed: RANDAO is non-slashable and must not require the DB.
        let resp = svc
            .sign_randao_reveal(req)
            .await
            .expect("sign_randao_reveal without a slashing DB must succeed (BUG-001 regression)");
        assert_eq!(
            resp.into_inner().signature.len(),
            96,
            "expected 96-byte BLS signature, got wrong length"
        );
    }

    /// Companion to BUG-001: slashable ops (sign_beacon_block) still fail closed
    /// without a DB — the fail-closed invariant must not be disturbed.
    #[tokio::test]
    async fn test_v2_sign_beacon_block_still_fails_closed_without_db() {
        let pubkey = test_pubkey_bytes();
        let svc = make_service(MockBackend::with_test_key()); // no DB

        let req = Request::new(SignBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });
        let err = svc.sign_beacon_block(req).await.unwrap_err();
        assert_eq!(
            err.code(),
            tonic::Code::Internal,
            "slashable op without DB must return Internal (fail-closed)"
        );
    }

    // --- Issue 1.2: gate-hoist (ADR-003 / FR-26) ---

    /// The gate is built ONCE at the composition root and injected via
    /// `new_v2_with_gate`; the gRPC service must hold *that same* `Arc<SigningGate>`
    /// instance, so a future HTTP transport sharing a clone shares the same slashing
    /// DB + in-memory `ValidatorLockMap` (FR-26).  The no-DB path keeps `gate = None`.
    #[tokio::test]
    async fn test_gate_hoist_injects_shared_gate_and_no_db_is_none() {
        // No-DB path: gate is None (the fail-closed path is preserved post-hoist).
        let no_db = make_service(MockBackend::with_test_key());
        assert!(no_db.gate.is_none(), "no-DB service must have gate = None");

        // Hoisted path: build ONE gate at the composition root, inject a clone.
        let db = Arc::new(slashing::SlashingDb::open_in_memory().unwrap());
        let backend = Arc::new(MockBackend::with_test_key());
        let shared_gate = Arc::new(SignerServiceImpl::build_gate(
            backend.clone(),
            db,
            crate::metrics::gate_metrics_for_test(),
        ));

        let svc = SignerServiceImpl::new_v2_with_gate(
            backend,
            "basic".to_string(),
            Arc::clone(&shared_gate),
        );

        let svc_gate = svc.gate.as_ref().expect("v2 service must have a gate");
        assert!(
            Arc::ptr_eq(svc_gate, &shared_gate),
            "new_v2_with_gate must inject the SAME Arc<SigningGate> (one shared gate, FR-26)"
        );
        assert_eq!(
            Arc::strong_count(&shared_gate),
            2,
            "exactly the composition-root Arc + the injected clone share the gate"
        );
    }

    // --- ListPublicKeys / GetStatus v2 ---

    #[tokio::test]
    async fn test_v2_list_public_keys() {
        // Use one real key for the backend (list_public_keys doesn't require valid BLS).
        let svc = make_service_v2(MockBackend::with_test_key());

        let resp =
            SignerServiceV2::list_public_keys(&svc, Request::new(ListPublicKeysRequestV2 {}))
                .await
                .unwrap();
        let pubkeys = resp.into_inner().pubkeys;
        assert_eq!(pubkeys.len(), 1);
    }

    #[tokio::test]
    async fn test_v2_get_status() {
        let svc = make_service_v2(MockBackend::with_test_key());

        let resp =
            SignerServiceV2::get_status(&svc, Request::new(GetStatusRequestV2 {})).await.unwrap();
        let status = resp.into_inner();
        assert!(status.ready);
        assert_eq!(status.key_count, 1);
    }

    // ── RF1-09: gRPC sign metrics via shared free-standing helper ─────────────

    fn make_service_v2_with_metrics(
        backend: MockBackend,
    ) -> (SignerServiceImpl, Arc<SignerMetrics>) {
        let metrics = Arc::new(SignerMetrics::new());
        let svc = make_service_v2(backend).with_metrics(Arc::clone(&metrics));
        (svc, metrics)
    }

    #[tokio::test]
    async fn test_v2_sign_beacon_block_records_sign_total() {
        let pubkey = test_pubkey_bytes();
        let (svc, metrics) = make_service_v2_with_metrics(MockBackend::with_test_key());

        let req = Request::new(SignBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });
        let resp = svc.sign_beacon_block(req).await.unwrap();
        assert_eq!(resp.into_inner().signature.len(), 96);

        assert_eq!(
            metrics
                .sign_total
                .with_label_values(&["basic", grpc_sign_type::BEACON_BLOCK, "success"])
                .get(),
            1
        );
        assert_eq!(
            metrics
                .sign_duration_seconds
                .with_label_values(&["basic", grpc_sign_type::BEACON_BLOCK])
                .get_sample_count(),
            1
        );
        assert_eq!(
            metrics.sign_errors_total.with_label_values(&["basic", "key_not_found"]).get(),
            0
        );
        // Encode scrape text after a real gRPC sign (RF1-09 scrape AC / L1).
        let scrape = String::from_utf8(metrics.encode().unwrap()).unwrap();
        assert!(scrape.contains("# TYPE rvc_signer_sign counter\n"), "scrape: {scrape}");
        assert!(
            scrape.contains(
                r#"rvc_signer_sign_total{backend="basic",type="beacon_block",result="success"} 1"#
            ),
            "scrape: {scrape}"
        );
    }

    #[tokio::test]
    async fn test_v2_sign_unknown_key_records_sign_error() {
        let db = Arc::new(slashing::SlashingDb::open_in_memory().unwrap());
        let metrics = Arc::new(SignerMetrics::new());
        let svc = SignerServiceImpl::new_v2(
            Arc::new(MockBackend::empty()),
            "basic".to_string(),
            Arc::clone(&db),
            crate::metrics::gate_metrics_for_test(),
        )
        .with_metrics(Arc::clone(&metrics));

        let pubkey = test_pubkey_bytes();
        let req = Request::new(SignBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });
        let err = svc.sign_beacon_block(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        assert_eq!(
            metrics
                .sign_total
                .with_label_values(&["basic", grpc_sign_type::BEACON_BLOCK, "error"])
                .get(),
            1
        );
        assert_eq!(
            metrics.sign_errors_total.with_label_values(&["basic", "key_not_found"]).get(),
            1,
            "classify_gate_error must feed sign_errors_total for KeyNotFound"
        );
        // Encode scrape text after a failing gRPC sign (RF1-09 scrape AC / L1).
        let scrape = String::from_utf8(metrics.encode().unwrap()).unwrap();
        assert!(scrape.contains("# TYPE rvc_signer_sign_errors counter\n"), "scrape: {scrape}");
        assert!(
            scrape.contains(
                r#"rvc_signer_sign_errors_total{backend="basic",error_type="key_not_found"} 1"#
            ),
            "scrape: {scrape}"
        );
    }

    #[tokio::test]
    async fn test_v2_sign_double_proposal_records_slashing_error_type() {
        // M1: gate slashing rejections must not collapse to error_type=internal.
        let pubkey = test_pubkey_bytes();
        let (svc, metrics) = make_service_v2_with_metrics(MockBackend::with_test_key());

        let req1 = Request::new(SignBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(100),
            fork_id: 4,
        });
        svc.sign_beacon_block(req1).await.unwrap();

        let mut different_ssz = sample_block_ssz(100);
        for b in &mut different_ssz[16..48] {
            *b ^= 0xFF;
        }
        let req2 = Request::new(SignBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: different_ssz,
            fork_id: 4,
        });
        let err = svc.sign_beacon_block(req2).await.unwrap_err();
        assert!(
            err.code() == tonic::Code::FailedPrecondition || err.code() == tonic::Code::Aborted,
            "expected slashing rejection, got {:?}",
            err.code()
        );

        assert_eq!(
            metrics.sign_errors_total.with_label_values(&["basic", "slashing"]).get(),
            1,
            "slashable rejection must record error_type=slashing (not internal)"
        );
        assert_eq!(
            metrics.sign_errors_total.with_label_values(&["basic", "internal"]).get(),
            0,
            "must not collapse slashing to internal"
        );
    }

    #[test]
    fn test_sign_recording_helper_no_ops_without_metrics() {
        // Free-standing helper is safe with None (also covered in metrics unit tests).
        // A7 absorption: the dispatcher calls this helper; handlers do not.
        use crate::metrics::record_sign;
        use std::time::Instant;
        record_sign(None, "basic", grpc_sign_type::BEACON_BLOCK, Instant::now(), Ok(()));
        record_sign(
            None,
            "basic",
            grpc_sign_type::BEACON_BLOCK,
            Instant::now(),
            Err("key_not_found"),
        );
    }

    /// A7 scrape gate: after a real gRPC sign via the dispatcher, the scrape
    /// text still contains the RF1-09 series (helper absorbed, not deleted).
    #[tokio::test]
    async fn test_a7_scrape_test_still_green() {
        let pubkey = test_pubkey_bytes();
        let (svc, metrics) = make_service_v2_with_metrics(MockBackend::with_test_key());
        let req = Request::new(SignBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });
        svc.sign_beacon_block(req).await.unwrap();
        let scrape = String::from_utf8(metrics.encode().unwrap()).unwrap();
        assert!(scrape.contains("rvc_signer_sign_total"), "scrape: {scrape}");
        assert!(scrape.contains("rvc_signer_sign_duration_seconds"), "scrape: {scrape}");
        // sign_errors_total is always registered even when zero.
        assert!(scrape.contains("rvc_signer_sign_errors_total") || scrape.contains("sign_total"));
        assert!(scrape.contains("beacon_block"), "scrape: {scrape}");
        assert!(scrape.contains("success"), "scrape: {scrape}");
        assert_eq!(
            metrics
                .sign_total
                .with_label_values(&["basic", grpc_sign_type::BEACON_BLOCK, "success"])
                .get(),
            1
        );
        assert_eq!(
            metrics
                .sign_duration_seconds
                .with_label_values(&["basic", grpc_sign_type::BEACON_BLOCK])
                .get_sample_count(),
            1
        );
    }

    #[tokio::test]
    async fn test_all_v2_handlers_record_sign_total() {
        // Table-driven across ALL labels so a future handler added without
        // recording fails the test (RF1-09 / D4 safety net). RPCs that reuse
        // an existing label (header/block, SignRoot aggregate/contribution)
        // are exercised in their own tests, never appended here.
        use eth_types::{
            encode_attestation_ssz, encode_blinded_beacon_block_ssz,
            encode_sync_committee_contribution_ssz, Attestation, AttestationData,
            BlindedBeaconBlock, Checkpoint, SyncCommitteeContribution,
        };

        let pubkey = test_pubkey_bytes();
        let (svc, metrics) = make_service_v2_with_metrics(MockBackend::with_test_key());

        // 1. beacon_block
        svc.sign_beacon_block(Request::new(SignBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(1000),
            fork_id: 4,
        }))
        .await
        .expect("beacon_block");

        // 2. blinded_beacon_block
        let blinded = BlindedBeaconBlock {
            slot: 1001,
            proposer_index: 1,
            parent_root: [0x33; 32],
            state_root: [0x44; 32],
            body: eth_types::external_vector_blinded_deneb_body().as_ssz_bytes(),
        };
        svc.sign_blinded_beacon_block(Request::new(SignBlindedBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: encode_blinded_beacon_block_ssz(&blinded, 4),
            fork_id: 4,
        }))
        .await
        .expect("blinded_beacon_block");

        // 3. randao_reveal
        svc.sign_randao_reveal(Request::new(SignRandaoRevealRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            epoch: 10,
            fork_id: 4,
        }))
        .await
        .expect("randao_reveal");

        // 4. attestation_data
        svc.sign_attestation_data(Request::new(SignAttestationDataRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            data: Some(crate::proto::signer_v2::AttestationData {
                slot: 320,
                index: 0,
                beacon_block_root: vec![0x33u8; 32],
                source: Some(crate::proto::signer_v2::Checkpoint {
                    epoch: 9,
                    root: vec![0x44u8; 32],
                }),
                target: Some(crate::proto::signer_v2::Checkpoint {
                    epoch: 10,
                    root: vec![0x55u8; 32],
                }),
            }),
            fork_id: 4,
        }))
        .await
        .expect("attestation_data");

        // 5. aggregate_and_proof
        let att = Attestation {
            aggregation_bits: vec![0xff, 0x01],
            data: AttestationData {
                slot: 320,
                index: 0,
                beacon_block_root: [0x33u8; 32],
                source: Checkpoint { epoch: 9, root: [0x44u8; 32] },
                target: Checkpoint { epoch: 10, root: [0x55u8; 32] },
            },
            signature: vec![0xaa; 96],
        };
        svc.sign_aggregate_and_proof(Request::new(SignAggregateAndProofRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            aggregator_index: 42,
            aggregate_ssz: encode_attestation_ssz(&att, 4),
            selection_proof: vec![0xbb; 96],
            fork_id: 4,
        }))
        .await
        .expect("aggregate_and_proof");

        // 6. sync_committee_message
        svc.sign_sync_committee_message(Request::new(SignSyncCommitteeMessageRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            slot: 500,
            beacon_block_root: vec![0xBB; 32],
            fork_id: 4,
        }))
        .await
        .expect("sync_committee_message");

        // 15. aggregation_slot
        svc.sign_selection_proof(Request::new(SignSelectionProofRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            slot: 650,
        }))
        .await
        .expect("selection_proof");

        // 7. sync_aggregator_selection_data
        svc.sign_sync_aggregator_selection_data(Request::new(
            SignSyncAggregatorSelectionDataRequest {
                pubkey: pubkey.to_vec(),
                fork_info: Some(sample_fork_info()),
                slot: 600,
                subcommittee_index: 3,
                fork_id: 4,
            },
        ))
        .await
        .expect("sync_aggregator_selection_data");

        // 8. contribution_and_proof
        let contrib = SyncCommitteeContribution {
            slot: 700,
            beacon_block_root: [0xBB; 32],
            subcommittee_index: 2,
            aggregation_bits: vec![0xff; 16],
            signature: vec![0xcc; 96],
        };
        svc.sign_contribution_and_proof(Request::new(SignContributionAndProofRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            aggregator_index: 42,
            contribution_ssz: encode_sync_committee_contribution_ssz(&contrib, 4),
            selection_proof: vec![0xcc; 96],
            fork_id: 4,
        }))
        .await
        .expect("contribution_and_proof");

        // 9. builder_registration
        svc.sign_builder_registration(Request::new(SignBuilderRegistrationRequest {
            pubkey: pubkey.to_vec(),
            fee_recipient: vec![0x11; 20],
            gas_limit: 30_000_000,
            timestamp: 1_700_000_000,
            genesis_fork_version: vec![],
        }))
        .await
        .expect("builder_registration");

        // 10. voluntary_exit
        svc.sign_voluntary_exit(Request::new(SignVoluntaryExitRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            epoch: 100,
            validator_index: 7,
            fork_id: 4,
        }))
        .await
        .expect("voluntary_exit");

        // New ALL labels (4.20b delta): SignRoot PTC + proposer preferences.
        svc.sign_root(Request::new(SignRootRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            object_root: vec![0x11; 32],
            duty: crate::proto::signer_v2::Duty::PayloadAttestation as i32,
            fork_id: 7,
            proposer_preferences: None,
        }))
        .await
        .expect("payload_attestation");

        svc.sign_root(Request::new(SignRootRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            object_root: vec![0x22; 32],
            duty: crate::proto::signer_v2::Duty::ProposerPreferences as i32,
            fork_id: 7,
            proposer_preferences: None,
        }))
        .await
        .expect("proposer_preferences");

        // 6.16 delta: SignRoot BUILDER_REQUEST_AUTH.
        svc.sign_root(Request::new(SignRootRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            object_root: vec![0x33; 32],
            duty: crate::proto::signer_v2::Duty::BuilderRequestAuth as i32,
            fork_id: 7,
            proposer_preferences: None,
        }))
        .await
        .expect("builder_request_auth");

        // 6.19 delta: SignRoot EXECUTION_PAYLOAD_ENVELOPE.
        svc.sign_root(Request::new(SignRootRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            object_root: vec![0x44; 32],
            duty: crate::proto::signer_v2::Duty::ExecutionPayloadEnvelope as i32,
            fork_id: 7,
            proposer_preferences: None,
        }))
        .await
        .expect("execution_payload_envelope");

        // Every type in the bounded set must have recorded a success.
        assert_eq!(
            grpc_sign_type::ALL.len(),
            15,
            "bounded type set must list every dispatched gRPC label"
        );
        for rpc_type in grpc_sign_type::ALL {
            assert_eq!(
                metrics.sign_total.with_label_values(&["basic", rpc_type, "success"]).get(),
                1,
                "handler for type={rpc_type} must record sign_total success via shared helper"
            );
            assert!(
                metrics
                    .sign_duration_seconds
                    .with_label_values(&["basic", rpc_type])
                    .get_sample_count()
                    >= 1,
                "handler for type={rpc_type} must record duration"
            );
        }
    }

    #[tokio::test]
    async fn test_sign_block_header_records_beacon_block_label_separately() {
        let pubkey = test_pubkey_bytes();
        let (svc, metrics) = make_service_v2_with_metrics(MockBackend::with_test_key());
        svc.sign_block_header(Request::new(SignBlockHeaderRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            header: Some(sample_header(42)),
            fork_id: 7,
        }))
        .await
        .expect("sign_block_header");
        assert_eq!(
            metrics
                .sign_total
                .with_label_values(&["basic", grpc_sign_type::BEACON_BLOCK, "success"])
                .get(),
            1
        );
    }

    #[tokio::test]
    async fn test_sign_root_aggregate_records_existing_label_separately() {
        let pubkey = test_pubkey_bytes();
        let (svc, metrics) = make_service_v2_with_metrics(MockBackend::with_test_key());
        svc.sign_root(Request::new(SignRootRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            object_root: vec![0xAA; 32],
            duty: crate::proto::signer_v2::Duty::AggregateAndProof as i32,
            fork_id: 4,
            proposer_preferences: None,
        }))
        .await
        .expect("sign_root aggregate");
        assert_eq!(
            metrics
                .sign_total
                .with_label_values(&["basic", grpc_sign_type::AGGREGATE_AND_PROOF, "success"])
                .get(),
            1
        );
    }

    #[tokio::test]
    async fn test_sign_root_contribution_records_existing_label_separately() {
        let pubkey = test_pubkey_bytes();
        let (svc, metrics) = make_service_v2_with_metrics(MockBackend::with_test_key());
        svc.sign_root(Request::new(SignRootRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            object_root: vec![0xBB; 32],
            duty: crate::proto::signer_v2::Duty::ContributionAndProof as i32,
            fork_id: 4,
            proposer_preferences: None,
        }))
        .await
        .expect("sign_root contribution");
        assert_eq!(
            metrics
                .sign_total
                .with_label_values(&["basic", grpc_sign_type::CONTRIBUTION_AND_PROOF, "success"])
                .get(),
            1
        );
    }

    #[tokio::test]
    async fn test_sign_block_header_slashing_row_uses_header_slot() {
        let pubkey = test_pubkey_bytes();
        let (svc, db) = make_service_v2_with_db(MockBackend::with_test_key());
        let header = sample_header(4242);
        let typed = decode_beacon_block_header(Some(header.clone())).unwrap();
        svc.sign_block_header(Request::new(SignBlockHeaderRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            header: Some(header),
            fork_id: 7,
        }))
        .await
        .expect("sign_block_header");

        let pubkey_hex = format!("0x{}", hex::encode(pubkey));
        let blocks = db.get_blocks(&pubkey_hex).expect("get_blocks");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].slot, 4242, "slashing row slot must come from the hashed header");

        let domain = crypto::compute_domain(
            eth_types::DOMAIN_BEACON_PROPOSER,
            [0x04, 0x00, 0x00, 0x00],
            [0u8; 32],
        );
        let signing_root = crypto::compute_signing_root(&typed.tree_hash_root().0, domain);
        let other = crypto::compute_signing_root(&[0xFFu8; 32], domain);
        assert_ne!(signing_root, other, "hashed header must not match an unrelated root");
    }

    #[tokio::test]
    async fn test_sign_block_header_malformed_root_rejected_before_backend() {
        let pubkey = test_pubkey_bytes();
        let (svc, calls) = make_counting_service();
        let mut header = sample_header(1);
        header.body_root = vec![0x33; 31];
        let err = svc
            .sign_block_header(Request::new(SignBlockHeaderRequest {
                pubkey: pubkey.to_vec(),
                fork_info: Some(sample_fork_info()),
                header: Some(header),
                fork_id: 7,
            }))
            .await
            .expect_err("short body_root must be rejected");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_sign_block_header_fork_id_8_rejected_before_backend() {
        let pubkey = test_pubkey_bytes();
        let (svc, calls) = make_counting_service();
        let err = svc
            .sign_block_header(Request::new(SignBlockHeaderRequest {
                pubkey: pubkey.to_vec(),
                fork_info: Some(sample_fork_info()),
                header: Some(sample_header(1)),
                fork_id: 8,
            }))
            .await
            .expect_err("fork_id 8 must fail closed");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_sign_root_unspecified_and_unknown_duty_rejected_before_backend() {
        let pubkey = test_pubkey_bytes();
        let (svc, calls) = make_counting_service();
        let unspecified = svc
            .sign_root(Request::new(SignRootRequest {
                pubkey: pubkey.to_vec(),
                fork_info: Some(sample_fork_info()),
                object_root: vec![0x11; 32],
                duty: crate::proto::signer_v2::Duty::Unspecified as i32,
                fork_id: 7,
                proposer_preferences: None,
            }))
            .await
            .expect_err("UNSPECIFIED must fail closed");
        assert_eq!(unspecified.code(), tonic::Code::InvalidArgument);

        let unknown = svc
            .sign_root(Request::new(SignRootRequest {
                pubkey: pubkey.to_vec(),
                fork_info: Some(sample_fork_info()),
                object_root: vec![0x11; 32],
                duty: 99,
                fork_id: 7,
                proposer_preferences: None,
            }))
            .await
            .expect_err("unknown duty must fail closed");
        assert_eq!(unknown.code(), tonic::Code::InvalidArgument);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_sign_root_fork_id_max_rejected_before_backend() {
        let pubkey = test_pubkey_bytes();
        let (svc, calls) = make_counting_service();
        let err = svc
            .sign_root(Request::new(SignRootRequest {
                pubkey: pubkey.to_vec(),
                fork_info: Some(sample_fork_info()),
                object_root: vec![0x11; 32],
                duty: crate::proto::signer_v2::Duty::PayloadAttestation as i32,
                fork_id: u32::MAX,
                proposer_preferences: None,
            }))
            .await
            .expect_err("u32::MAX fork_id must fail closed");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_sign_root_execution_payload_envelope_matches_kat() {
        let pubkey = test_pubkey_bytes();
        let svc = make_service_v2(MockBackend::with_test_key());
        let object_root =
            hex::decode("98f593cc36356b342abda8c5d87daa12afb5ea0595eeeb7393bf04d39acc381a")
                .unwrap();
        let resp = svc
            .sign_root(Request::new(SignRootRequest {
                pubkey: pubkey.to_vec(),
                fork_info: Some(gloas_fork_info()),
                object_root,
                duty: crate::proto::signer_v2::Duty::ExecutionPayloadEnvelope as i32,
                fork_id: 7,
                proposer_preferences: None,
            }))
            .await
            .expect("gloas execution payload envelope");
        let kat: [u8; 32] = hex::decode(
            rvc_spec_vectors::gloas_signing_kat::KAT_GLOAS_EXECUTION_PAYLOAD_ENVELOPE_SIGNING_ROOT,
        )
        .unwrap()
        .try_into()
        .unwrap();
        let expected = test_secret_key().sign(&kat).to_bytes().to_vec();
        assert_eq!(resp.into_inner().signature, expected);
    }

    #[tokio::test]
    async fn test_sign_root_payload_attestation_matches_kat_gloas() {
        let pubkey = test_pubkey_bytes();
        let svc = make_service_v2(MockBackend::with_test_key());
        let object_root =
            hex::decode(rvc_spec_vectors::spec_kat::SPEC_GLOAS_PAYLOADATTESTATIONDATA_ROOT)
                .unwrap();
        let resp = svc
            .sign_root(Request::new(SignRootRequest {
                pubkey: pubkey.to_vec(),
                fork_info: Some(gloas_fork_info()),
                object_root,
                duty: crate::proto::signer_v2::Duty::PayloadAttestation as i32,
                fork_id: 7,
                proposer_preferences: None,
            }))
            .await
            .expect("gloas payload attestation");
        let kat: [u8; 32] =
            hex::decode(rvc_spec_vectors::spec_kat::KAT_GLOAS_PAYLOAD_ATTESTATION_SIGNING_ROOT)
                .unwrap()
                .try_into()
                .unwrap();
        let expected = test_secret_key().sign(&kat).to_bytes().to_vec();
        assert_eq!(resp.into_inner().signature, expected);
    }

    #[tokio::test]
    async fn test_sign_root_proposer_preferences_matches_kat_gloas() {
        let pubkey = test_pubkey_bytes();
        let svc = make_service_v2(MockBackend::with_test_key());
        let object_root =
            hex::decode(rvc_spec_vectors::spec_kat::SPEC_GLOAS_PROPOSERPREFERENCES_ROOT).unwrap();
        let resp = svc
            .sign_root(Request::new(SignRootRequest {
                pubkey: pubkey.to_vec(),
                fork_info: Some(gloas_fork_info()),
                object_root,
                duty: crate::proto::signer_v2::Duty::ProposerPreferences as i32,
                fork_id: 7,
                proposer_preferences: None,
            }))
            .await
            .expect("gloas proposer preferences");
        let kat: [u8; 32] =
            hex::decode(rvc_spec_vectors::spec_kat::KAT_GLOAS_PROPOSER_PREFERENCES_SIGNING_ROOT)
                .unwrap()
                .try_into()
                .unwrap();
        let expected = test_secret_key().sign(&kat).to_bytes().to_vec();
        assert_eq!(resp.into_inner().signature, expected);
    }

    #[tokio::test]
    async fn test_sign_root_builder_request_auth_matches_kat() {
        let pubkey = test_pubkey_bytes();
        let svc = make_service_v2(MockBackend::with_test_key());
        let object_root = hex::decode(
            rvc_spec_vectors::builder_request_auth_kat::SPEC_GLOAS_BUILDERREQUESTAUTH_ROOT,
        )
        .unwrap();
        let resp = svc
            .sign_root(Request::new(SignRootRequest {
                pubkey: pubkey.to_vec(),
                fork_info: Some(gloas_fork_info()),
                object_root,
                duty: crate::proto::signer_v2::Duty::BuilderRequestAuth as i32,
                fork_id: 7,
                proposer_preferences: None,
            }))
            .await
            .expect("builder request auth");
        let kat: [u8; 32] = hex::decode(
            rvc_spec_vectors::builder_request_auth_kat::KAT_GLOAS_BUILDER_REQUEST_AUTH_SIGNING_ROOT,
        )
        .unwrap()
        .try_into()
        .unwrap();
        let expected = test_secret_key().sign(&kat).to_bytes().to_vec();
        assert_eq!(resp.into_inner().signature, expected);
    }

    #[tokio::test]
    async fn test_legacy_ssz_block_still_rejects_fork_id_7() {
        let pubkey = test_pubkey_bytes();
        let svc = make_service_v2(MockBackend::with_test_key());
        let err = svc
            .sign_beacon_block(Request::new(SignBeaconBlockRequest {
                pubkey: pubkey.to_vec(),
                fork_info: Some(sample_fork_info()),
                block_ssz: sample_block_ssz(42),
                fork_id: 7,
            }))
            .await
            .expect_err("legacy SSZ path must keep rejecting Gloas");
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("unknown fork_id: 7"));
    }

    // ── SEC-4: primary client-CN allow-list ───────────────────────────────────
    //
    // Without real TLS on the request, extract_client_cn returns "unknown".
    // That matches production when a cert has no parseable CN and is the same
    // harness the DVT peer_service tests use for unauth CN checks.

    fn make_service_v2_with_allow_list(backend: MockBackend, cns: &[&str]) -> SignerServiceImpl {
        let list = Arc::new(audit::ClientCnAllowList::from_cns(cns.iter().copied()));
        make_service_v2(backend).with_client_cn_allow_list(Some(list))
    }

    /// Non-allow-listed CN is rejected before signing; no signature is returned
    /// and an audit-log entry is emitted (`result=client_cn_not_allowed`).
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_non_allowlisted_cn_rejected_no_signature() {
        let pubkey = test_pubkey_bytes();
        // Allow-list does not include "unknown" (the no-TLS CN).
        let svc = make_service_v2_with_allow_list(MockBackend::with_test_key(), &["vc-A"]);

        let req = Request::new(SignBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });
        let err = svc.sign_beacon_block(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        assert!(
            err.message().contains("not on the allow-list"),
            "unexpected message: {}",
            err.message()
        );
        assert!(
            logs_contain("client_cn_not_allowed") || logs_contain("sign request audit"),
            "expected audit-log entry on rejection"
        );
    }

    /// Allow-listed CN succeeds (no-TLS harness lists `"unknown"` explicitly).
    #[tokio::test]
    async fn test_allowlisted_cn_succeeds() {
        let pubkey = test_pubkey_bytes();
        let svc = make_service_v2_with_allow_list(MockBackend::with_test_key(), &["unknown"]);

        let req = Request::new(SignBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });
        let resp = svc.sign_beacon_block(req).await.expect("allow-listed CN must sign");
        assert_eq!(resp.into_inner().signature.len(), 96);
    }

    /// No allow-list configured → request succeeds, and the startup warning
    /// helper emits the SEC-4 operator message.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_no_allowlist_configured_succeeds_with_startup_warning() {
        let pubkey = test_pubkey_bytes();
        // Default constructors leave client_cn_allow_list = None.
        let svc = make_service_v2(MockBackend::with_test_key());
        assert!(svc.client_cn_allow_list.is_none());

        let req = Request::new(SignBeaconBlockRequest {
            pubkey: pubkey.to_vec(),
            fork_info: Some(sample_fork_info()),
            block_ssz: sample_block_ssz(42),
            fork_id: 4,
        });
        let resp = svc.sign_beacon_block(req).await.expect("no allow-list must accept");
        assert_eq!(resp.into_inner().signature.len(), 96);

        // Startup path (main.rs) calls this when --allowed-client-cns is unset.
        audit::log_missing_client_cn_allow_list_warning();
        assert!(
            logs_contain("No client-CN allow-list configured")
                || logs_contain("allowed-client-cns")
                || logs_contain("SEC-4"),
            "expected SEC-4 startup warning"
        );
    }

    /// DVT allow-list semantics stay independent of the primary path (SEC-4).
    /// Primary `ClientCnAllowList` and DVT `AllowedPeers` share exact CN match
    /// only; DVT still binds CN → share_index via its own loader/API.
    #[test]
    fn test_dvt_path_unchanged() {
        // Primary allow-list is CN-only and does not involve share_index.
        let primary = audit::ClientCnAllowList::from_cns(["peer-A"]);
        assert!(primary.contains("peer-A"));
        assert!(!primary.contains("peer-X"));

        // DVT AllowedPeers API (lookup + contains_cn) remains the authorization
        // primitive for PeerSignerServiceImpl; SEC-4 does not alter it.
        // When the dvt feature is off this still documents the contract via the
        // primary type; with dvt on we exercise AllowedPeers directly.
        #[cfg(feature = "dvt")]
        {
            use crate::dvt::allow_list::{AllowedPeer, AllowedPeers};
            let dvt = AllowedPeers {
                peers: vec![AllowedPeer {
                    peer_cn: "peer-A".to_string(),
                    share_index: 1,
                    addr: None,
                }],
            };
            assert!(dvt.contains_cn("peer-A"));
            assert_eq!(dvt.lookup_by_cn("peer-A").map(|p| p.share_index), Some(1));
            assert!(dvt.lookup_by_cn("peer-X").is_none());
            // share_index binding is DVT-only — primary has no equivalent field.
            assert_ne!(dvt.lookup_by_cn("peer-A").unwrap().share_index, 0);
        }
    }

    // ── TRC-3c T10 / T11: handler span parents from inbound traceparent ─────

    #[derive(Debug)]
    struct GrpcSignHit {
        otel_name: Option<String>,
        trace_id: Option<String>,
        span_id: Option<String>,
    }

    struct GrpcSignCapture {
        hits: Arc<std::sync::Mutex<Vec<GrpcSignHit>>>,
    }

    impl GrpcSignCapture {
        fn record_otel<S>(&self, span: &tracing_subscriber::registry::SpanRef<'_, S>)
        where
            S: for<'lookup> tracing_subscriber::registry::LookupSpan<'lookup>,
        {
            if span.name() != "grpc.sign" {
                return;
            }
            let extensions = span.extensions();
            let Some(data) = extensions.get::<tracing_opentelemetry::OtelData>() else {
                return;
            };
            let trace_id = data.trace_id().map(|id| id.to_string());
            let span_id = data.span_id().map(|id| id.to_string());
            let mut hits = self.hits.lock().expect("grpc sign hits");
            if let Some(hit) = hits.iter_mut().rev().find(|hit| hit.trace_id.is_none()) {
                hit.trace_id = trace_id;
                hit.span_id = span_id;
            }
        }
    }

    struct OtelNameVisitor {
        otel_name: Option<String>,
    }

    impl tracing::field::Visit for OtelNameVisitor {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "otel.name" {
                self.otel_name = Some(value.to_string());
            }
        }

        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "otel.name" && self.otel_name.is_none() {
                let rendered = format!("{value:?}");
                self.otel_name = Some(rendered.trim_matches('"').to_string());
            }
        }
    }

    impl<S> tracing_subscriber::Layer<S> for GrpcSignCapture
    where
        S: tracing::Subscriber + for<'lookup> tracing_subscriber::registry::LookupSpan<'lookup>,
    {
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            _id: &tracing::span::Id,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if attrs.metadata().name() != "grpc.sign" {
                return;
            }
            let mut visitor = OtelNameVisitor { otel_name: None };
            attrs.record(&mut visitor);
            self.hits.lock().expect("grpc sign hits").push(GrpcSignHit {
                otel_name: visitor.otel_name,
                trace_id: None,
                span_id: None,
            });
        }

        fn on_enter(&self, id: &tracing::span::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
            if let Some(span) = ctx.span(id) {
                self.record_otel(&span);
            }
        }
    }

    struct OtelGuard {
        hits: Arc<std::sync::Mutex<Vec<GrpcSignHit>>>,
        _default: tracing::subscriber::DefaultGuard,
        _provider: opentelemetry_sdk::trace::SdkTracerProvider,
    }

    fn install_otel_capture() -> OtelGuard {
        use opentelemetry::trace::TracerProvider as _;
        use tracing_subscriber::layer::SubscriberExt;

        let hits = Arc::new(std::sync::Mutex::new(Vec::new()));
        let capture = GrpcSignCapture { hits: Arc::clone(&hits) };
        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
            .with_sampler(opentelemetry_sdk::trace::Sampler::AlwaysOn)
            .build();
        let tracer = provider.tracer("rvc-signer-server-test");
        let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);
        opentelemetry::global::set_text_map_propagator(
            opentelemetry_sdk::propagation::TraceContextPropagator::new(),
        );
        // Capture sits under the OTel layer so `on_enter` reads a built context.
        let subscriber =
            tracing_subscriber::registry::Registry::default().with(capture).with(otel_layer);
        let default = tracing::subscriber::set_default(subscriber);
        OtelGuard { hits, _default: default, _provider: provider }
    }

    fn traceparent_value(
        trace_id: &str,
        span_id: &str,
    ) -> tonic::metadata::MetadataValue<tonic::metadata::Ascii> {
        format!("00-{trace_id}-{span_id}-01").parse().expect("traceparent")
    }

    /// T10: seeded `traceparent` → `sign_randao_reveal`'s handler span is a child
    /// of the caller (same trace id, distinct span id), not a link and not a
    /// fresh root.
    #[tokio::test(flavor = "current_thread")]
    async fn test_t10_sign_randao_reveal_span_is_child_of_caller() {
        let guard = install_otel_capture();
        let trace_id = "0af7651916cd43dd8448eb211c80319c";
        let parent_span_id = "b7ad6b7169203331";
        let mut req = Request::new(SignRandaoRevealRequest::default());
        req.metadata_mut().insert("traceparent", traceparent_value(trace_id, parent_span_id));

        let svc = SignerServiceImpl::new(Arc::new(MockBackend::empty()), "test".to_string());
        let err = SignerServiceV2::sign_randao_reveal(&svc, req).await.expect_err("empty pubkey");
        assert!(err.message().contains("pubkey"));

        let hits = guard.hits.lock().expect("hits");
        let hit = hits.last().expect("handler span recorded");
        assert_eq!(hit.otel_name.as_deref(), Some("signer.v2.sign_randao_reveal"));
        assert_eq!(
            hit.trace_id.as_deref(),
            Some(trace_id),
            "handler span must continue the caller trace, not a link or fresh root: {hit:?}"
        );
        let child_span = hit.span_id.as_deref().expect("handler span id");
        assert_ne!(child_span, parent_span_id, "child span id must differ from the caller");
        assert!(!child_span.chars().all(|c| c == '0'), "child span id must be non-zero");
    }

    /// T11: no `traceparent` → the handler span is a fresh non-zero root and
    /// the call does not panic.
    #[tokio::test(flavor = "current_thread")]
    async fn test_t11_sign_randao_reveal_without_traceparent_is_fresh_trace() {
        let guard = install_otel_capture();
        let req = Request::new(SignRandaoRevealRequest::default());
        let svc = SignerServiceImpl::new(Arc::new(MockBackend::empty()), "test".to_string());
        let err = SignerServiceV2::sign_randao_reveal(&svc, req)
            .await
            .expect_err("empty pubkey must fail, not panic");
        assert!(err.message().contains("pubkey"));

        let hits = guard.hits.lock().expect("hits");
        let hit = hits.last().expect("handler span recorded");
        assert_eq!(hit.otel_name.as_deref(), Some("signer.v2.sign_randao_reveal"));
        let trace_id = hit.trace_id.as_deref().expect("fresh root trace id");
        assert_ne!(trace_id, "00000000000000000000000000000000", "fresh root must be non-zero");
        assert_ne!(
            trace_id, "0af7651916cd43dd8448eb211c80319c",
            "absent traceparent must not continue the T10 fixture trace"
        );
    }

    fn assert_t10_child_span(
        hit: &GrpcSignHit,
        otel_name: &str,
        trace_id: &str,
        parent_span_id: &str,
    ) {
        assert_eq!(hit.otel_name.as_deref(), Some(otel_name));
        assert_eq!(
            hit.trace_id.as_deref(),
            Some(trace_id),
            "handler span must continue the caller trace, not a link or fresh root: {hit:?}"
        );
        let child_span = hit.span_id.as_deref().expect("handler span id");
        assert_ne!(child_span, parent_span_id, "child span id must differ from the caller");
        assert!(!child_span.chars().all(|c| c == '0'), "child span id must be non-zero");
    }

    /// T10 on a handler converted in TRC-3d: seeded `traceparent` parents
    /// `sign_attestation_data` (same trace id, distinct span id).
    #[tokio::test(flavor = "current_thread")]
    async fn test_t10_sign_attestation_data_span_is_child_of_caller() {
        let guard = install_otel_capture();
        let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let parent_span_id = "00f067aa0ba902b7";
        let mut req = Request::new(SignAttestationDataRequest::default());
        req.metadata_mut().insert("traceparent", traceparent_value(trace_id, parent_span_id));

        let svc = SignerServiceImpl::new(Arc::new(MockBackend::empty()), "test".to_string());
        let err =
            SignerServiceV2::sign_attestation_data(&svc, req).await.expect_err("empty pubkey");
        assert!(err.message().contains("pubkey"));

        let hits = guard.hits.lock().expect("hits");
        let hit = hits.last().expect("handler span recorded");
        assert_t10_child_span(hit, "signer.v2.sign_attestation_data", trace_id, parent_span_id);
    }

    /// T10 on a second newly converted handler, independent of the attestation
    /// oracle (its own trace id and its own `otel.name`).
    #[tokio::test(flavor = "current_thread")]
    async fn test_t10_sign_voluntary_exit_span_is_child_of_caller() {
        let guard = install_otel_capture();
        let trace_id = "6e4a2c1b90f847d5a3b2c1d0e9f84756";
        let parent_span_id = "c2d3e4f506172839";
        let mut req = Request::new(SignVoluntaryExitRequest::default());
        req.metadata_mut().insert("traceparent", traceparent_value(trace_id, parent_span_id));

        let svc = SignerServiceImpl::new(Arc::new(MockBackend::empty()), "test".to_string());
        let err = SignerServiceV2::sign_voluntary_exit(&svc, req).await.expect_err("empty pubkey");
        assert!(err.message().contains("pubkey"));

        let hits = guard.hits.lock().expect("hits");
        let hit = hits.last().expect("handler span recorded");
        assert_t10_child_span(hit, "signer.v2.sign_voluntary_exit", trace_id, parent_span_id);
    }
}
