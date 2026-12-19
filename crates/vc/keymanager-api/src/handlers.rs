use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use common_metrics::Gauge;
use observability::logging::{RedactedUrl, TruncatedPubkey};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tracing::{error, info, warn, Instrument};

use crate::error::{
    map_delete_keystore_item_error, map_delete_remote_key_item_error,
    map_import_keystore_item_error, map_import_remote_key_item_error, map_slashing_export_error,
    map_slashing_protection_error, map_url_validation_error, ApiError,
};
use crate::lifecycle::{ConfigRemoval, ConfigTouch, DoppelgangerLifecycle, ImportKind};
use crate::traits::{
    DeleteKeystoreError, DeleteRemoteKeyError, ImportKeystoreError, ImportRemoteKeyError,
    KeystoreManager, Pubkey, QuiesceError, RemoteKeyManager, SlashingProtection,
    ValidatorConfigManager, ValidatorManager, VoluntaryExitManager,
};
use crate::types::{
    DeleteKeystoreResult, DeleteKeystoresRequest, DeleteKeystoresResponse, DeleteRemoteKeyResult,
    DeleteRemoteKeyStatus, DeleteRemoteKeysRequest, DeleteRemoteKeysResponse, DeleteStatus,
    FeeRecipientData, FeeRecipientResponse, GasLimitData, GasLimitResponse, GraffitiData,
    GraffitiResponse, ImportKeystoreResult, ImportKeystoresRequest, ImportKeystoresResponse,
    ImportRemoteKeyResult, ImportRemoteKeyStatus, ImportRemoteKeysRequest,
    ImportRemoteKeysResponse, ImportStatus, KeystoreInfo, ListKeystoresResponse,
    ListRemoteKeysResponse, RemoteKeyEntry, SetFeeRecipientRequest, SetGasLimitRequest,
    SetGraffitiRequest, VoluntaryExitQuery, VoluntaryExitResponse,
};
use crate::url_validator;

pub struct AppState {
    pub keystore_manager: Arc<dyn KeystoreManager>,
    pub slashing_protection: Arc<dyn SlashingProtection>,
    pub validator_manager: Arc<dyn ValidatorManager>,
    /// KM-2 / SF-3 lifecycle: window, cancel tokens, state lock, monitor.
    ///
    /// See [`DoppelgangerLifecycle`] for the lock-ordering invariant. Handlers
    /// must not open-code token displacement or enable-task spawning.
    pub doppelganger: Arc<DoppelgangerLifecycle>,
    pub remote_key_manager: Arc<dyn RemoteKeyManager>,
    pub config_manager: Arc<dyn ValidatorConfigManager>,
    pub exit_manager: Option<Arc<dyn VoluntaryExitManager>>,
    pub allow_insecure_remote_signer: bool,
    pub attesting_enabled: Arc<AtomicBool>,
    /// `rvc_attesting_enabled`: 1 while `attesting_enabled` is set, else 0.
    pub attesting_enabled_gauge: Gauge,
    /// Last time `set_attesting_enabled` was accepted; used for rate limiting.
    pub last_set_attesting_enabled: Mutex<Option<tokio::time::Instant>>,
    /// ISSUE-4.7 / L-7: per-API-token rate limit on `import_keystores`.
    ///
    /// Each entry maps a 32-byte SHA-256 of the bearer token to the timestamps
    /// of recent `import_keystores` invocations within the rolling
    /// `IMPORT_KEYSTORES_WINDOW_SECS` window.  Excess attempts return
    /// HTTP 429 with `Retry-After`, preventing thousands of bogus passwords
    /// from CPU-grinding the host on the keystore decrypt path.
    pub import_keystores_rate:
        Mutex<HashMap<[u8; 32], std::collections::VecDeque<tokio::time::Instant>>>,
    /// The limits of the blocking work of `POST` and `DELETE /eth/v1/remotekeys`
    /// and of `DELETE /eth/v1/keystores`.
    pub remote_key_limits: RemoteKeyLimits,
}

/// The limits of the blocking work of `/eth/v1/remotekeys` and of
/// `DELETE /eth/v1/keystores`.
///
/// The two limits are separate, so slow DNS cannot stall a remote key delete
/// or a keystore delete.
#[derive(Debug, Default)]
pub struct RemoteKeyLimits {
    /// The remote key imports and deletes, and the key-set calls of a
    /// keystore delete.
    pub calls: RemoteKeyCallLimit,
    /// The DNS lookups of the URL check of `POST /eth/v1/remotekeys`.
    pub dns: url_validator::DnsLookupLimit,
}

/// How many key-set calls of `POST` and `DELETE /eth/v1/remotekeys` and
/// `DELETE /eth/v1/keystores` run on the blocking pool at the same time.
///
/// Each call can wait for the `TrackedKeys` lock while a keystore import holds
/// it. The default keystore import KDF budget also runs two derivations at a
/// time.
pub const REMOTE_KEY_CALL_CONCURRENCY: usize = 2;

/// The limit of the blocking key-set calls, shared by `POST` and `DELETE
/// /eth/v1/remotekeys` and by the membership snapshot, the signing-gate
/// close and each keystore removal of `DELETE /eth/v1/keystores`.
///
/// All these calls wait for the same `TrackedKeys` lock, so they share one
/// limit. A request takes the permit before that lock and before `state_lock`,
/// and never waits for a permit while it holds one of them.
///
/// A request waits for a permit in async code, before it starts a blocking
/// task. The permit moves into the blocking task and is released after the
/// call and its span exit. A dropped handler does not release it earlier.
#[derive(Debug)]
pub struct RemoteKeyCallLimit(Arc<Semaphore>);

impl Default for RemoteKeyCallLimit {
    /// A limit of [`REMOTE_KEY_CALL_CONCURRENCY`] calls.
    fn default() -> Self {
        Self(Arc::new(Semaphore::new(REMOTE_KEY_CALL_CONCURRENCY)))
    }
}

#[derive(Debug, Deserialize)]
pub struct SetAttestingRequest {
    pub enabled: bool,
}

#[derive(Debug, Serialize)]
pub struct SetAttestingResponse {
    pub enabled: bool,
}

pub async fn list_keystores(State(state): State<Arc<AppState>>) -> Json<ListKeystoresResponse> {
    // Per Keymanager API spec, GET /eth/v1/keystores returns only local keys.
    // Remote keys are returned by GET /eth/v1/remotekeys.
    //
    // SEC-1a: `list_keys` is the full local signing registry (boot-loaded
    // keystore-dir / secret-provider keys and API-imported keys), not only
    // keys imported via this API.
    let local_keys = state.keystore_manager.list_keys();

    let data: Vec<KeystoreInfo> = local_keys
        .into_iter()
        .map(|pk| {
            // M-12: expose whether this key has passed the doppelganger window.
            let doppelganger_safe = state.doppelganger.is_doppelganger_safe(&pk);
            KeystoreInfo {
                validating_pubkey: format!("0x{}", hex::encode(pk)),
                derivation_path: None,
                // All local keys are deletable via DELETE /eth/v1/keystores
                // (including boot-loaded keys after SEC-1a). Remote keys are
                // listed on /remotekeys, not here.
                readonly: false,
                doppelganger_safe,
            }
        })
        .collect();

    info!(count = data.len(), "Listed local keystores");

    Json(ListKeystoresResponse { data })
}

pub async fn import_keystores(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(request): Json<ImportKeystoresRequest>,
) -> Result<Json<ImportKeystoresResponse>, ApiError> {
    let span = tracing::info_span!(
        "keymanager.import_keystores",
        keymanager.count = request.keystores.len(),
    );
    // `Instrument` enters the span per poll. A `Span::enter` guard must not
    // be held across the import awaits (axum requires the handler future to be Send).
    async move {
        // ISSUE-4.7 / L-7: per-API-token rate limit on the decrypt path.
        // Refused calls return 429 with Retry-After and never reach the
        // CPU-bound keystore decryption loop.
        check_import_keystores_rate(&state, &headers)?;

        info!(count = request.keystores.len(), "Importing keystores");

        if request.keystores.len() != request.passwords.len() {
            return Err(ApiError::BadRequest(
                "keystores and passwords arrays must have the same length".into(),
            ));
        }

        // Import slashing protection FIRST — before any keystores are activated.
        // This prevents a window where signing keys exist without slashing records.
        if let Some(ref slashing_json) = request.slashing_protection {
            if let Err(e) = state.slashing_protection.import_interchange(slashing_json).await {
                return Err(map_slashing_protection_error(e, "slashing protection import failed"));
            }
        }

        let mut results = Vec::with_capacity(request.keystores.len());

        for (keystore_json, password) in request.keystores.iter().zip(request.passwords.iter()) {
            match state.keystore_manager.import_keystore(keystore_json, password).await {
                Ok(pubkey) => {
                    let pubkey_hex = format!("0x{}", hex::encode(pubkey));
                    info!(
                        pubkey = %TruncatedPubkey::new(&pubkey_hex),
                        status = "imported",
                        "Keystore import result"
                    );
                    // M-12 + KM-2: register disabled validator, start monitoring,
                    // displace any prior enable task, and spawn the window task.
                    // Owned by [`DoppelgangerLifecycle`] so local and remote imports
                    // share one path (ImportKind::Local).
                    //
                    // A client disconnect drops this handler during `import_keystore`
                    // and never reaches `on_import`. That skip is intentional.
                    // The blocking import calls `admit`, which registers the key with
                    // `ForwardWindowMachine::register_for_import` (Pending;
                    // Unmonitored cannot sign either) and, when the doppelganger
                    // window is non-zero, persists `enabled = false` before the
                    // signer is published. `on_import` repeats that registration and
                    // starts the wall-clock enable task. The key starts Pending and
                    // refuses signing while Pending. Liveness can move it to Safe
                    // without `on_import`; after that, automatic duties stay
                    // withheld by the store hold, but voluntary exit is gated only
                    // by the forward window, and the API may report
                    // `doppelganger_safe = true` while the row stays disabled.
                    // A disconnect skips `on_import`, so nothing in this process
                    // releases that hold, and the key stays disabled (#628). The
                    // keystore adapter logs a warning that names the key. A
                    // restart reconciles an elapsed hold, or an operator
                    // recovers the row explicitly. With
                    // doppelganger disabled there is no hold. A later restart
                    // with that hold still open, or with an import sidecar still
                    // on disk, registers the key through `register_for_import`
                    // again, so epoch 0 and slashing history cannot skip the
                    // window. The sidecar is removed only after this process
                    // observes the forward window to Safe.
                    // It waits for a lock and writes a file, so it runs on the
                    // blocking pool. It runs to its end after a disconnect, so
                    // it also logs its error there.
                    let doppelganger = Arc::clone(&state.doppelganger);
                    let span = tracing::Span::current();
                    let armed = tokio::task::spawn_blocking(move || {
                        span.in_scope(|| {
                            doppelganger
                                .on_import(pubkey, ImportKind::Local)
                                .inspect_err(|e| log_key_stays_disabled(&pubkey, e))
                        })
                    })
                    .await
                    .unwrap_or_else(|e| {
                        let failure = task_failure("keystore import lifecycle", &e);
                        log_key_stays_disabled(&pubkey, &failure);
                        Err(failure)
                    });
                    if armed.is_err() {
                        results.push(ImportKeystoreResult {
                            status: ImportStatus::Error,
                            message: "imported key stays disabled; validators file update failed and a retry is a duplicate".into(),
                        });
                        continue;
                    }

                    results.push(ImportKeystoreResult {
                        status: ImportStatus::Imported,
                        message: String::new(),
                    });
                }
                Err(ImportKeystoreError::Duplicate) => {
                    info!(status = "duplicate", "Keystore import result");
                    results.push(ImportKeystoreResult {
                        status: ImportStatus::Duplicate,
                        message: "key already exists".into(),
                    });
                }
                Err(ImportKeystoreError::DeleteInProgress) => {
                    info!(status = "error", "Keystore import result");
                    results.push(ImportKeystoreResult {
                        status: ImportStatus::Error,
                        message: map_import_keystore_item_error(
                            ImportKeystoreError::DeleteInProgress,
                        ),
                    });
                }
                Err(e) => {
                    results.push(ImportKeystoreResult {
                        status: ImportStatus::Error,
                        message: map_import_keystore_item_error(e),
                    });
                }
            }
        }

        Ok(Json(ImportKeystoresResponse { data: results }))
    }
    .instrument(span)
    .await
}

/// The in-flight count taken by [`KeystoreManager::membership_for_delete`]
/// for the pubkeys of one DELETE request.
///
/// The last drop calls [`KeystoreManager::end_delete_export`] on the thread
/// that drops it: an async worker, a blocking thread, or the thread that shuts
/// the runtime down. That call does not wait for a long lock, so the count
/// ends exactly once, at once, in each path, also when the handler is dropped
/// at an await. Each blocking task of the DELETE holds a clone, so the count
/// ends after the last task ends.
struct DeleteExportCount {
    keys: Arc<dyn KeystoreManager>,
    members: Vec<Pubkey>,
}

impl Drop for DeleteExportCount {
    fn drop(&mut self) {
        self.keys.end_delete_export(&self.members);
    }
}

pub async fn delete_keystores(
    State(state): State<Arc<AppState>>,
    Json(request): Json<DeleteKeystoresRequest>,
) -> Result<Json<DeleteKeystoresResponse>, ApiError> {
    let span = tracing::info_span!(
        "keymanager.delete_keystores",
        keymanager.count = request.pubkeys.len(),
    );
    // `Instrument` enters the span per poll. A `Span::enter` guard must not
    // be held across the drain await.
    async move { delete_keystores_inner(state, request).await }.instrument(span).await
}

async fn delete_keystores_inner(
    state: Arc<AppState>,
    request: DeleteKeystoresRequest,
) -> Result<Json<DeleteKeystoresResponse>, ApiError> {
    warn!(count = request.pubkeys.len(), "Deleting keystores");

    // Parse all pubkeys. Membership is decided under the import/delete lock
    // (`membership_for_delete`), which also records the in-flight count before
    // releasing that lock. Only that set is disabled and drained. The export
    // also includes parsed keys that are neither loaded nor remote-registered
    // after the drain. A key admitted afterwards must not be removed.
    // `begin_delete_export` must not count again. A key of the gRPC remote
    // signer is never a member, also when it is a local key too: the signer
    // signs it through the gRPC signer, so it is refused untouched (#1233).
    //
    // Each call that can wait for the `TrackedKeys` lock runs on the blocking
    // pool, under a permit of the key-set call limit: an import holds that
    // lock across its file writes and fsyncs.
    let parsed: Vec<Result<Pubkey, String>> =
        request.pubkeys.iter().map(|s| parse_pubkey(s)).collect();
    let candidates: Vec<Pubkey> = parsed.iter().filter_map(|r| r.as_ref().ok().copied()).collect();
    let call_state = Arc::clone(&state);
    let call_candidates: Vec<Pubkey> = candidates
        .iter()
        .filter(|pubkey| !state.remote_key_manager.has_grpc_remote_key(pubkey))
        .copied()
        .collect();
    // The count is made in the task, right after it is taken, so a dropped
    // handler or a panic in `begin_delete_export` cannot lose it.
    let export_count = run_key_set_call(&state.remote_key_limits.calls, move || {
        let keys = &call_state.keystore_manager;
        let members = keys.membership_for_delete(&call_candidates);
        let count = Arc::new(DeleteExportCount { keys: Arc::clone(keys), members });
        keys.begin_delete_export(&count.members);
        count
    })
    .await
    .map_err(|e| {
        error!(
            task_id = %e.id(),
            kind = join_kind(&e),
            "keystore delete membership task did not finish"
        );
        ApiError::Internal("keystore delete failed; no keystores deleted".into())
    })?;

    delete_exported_keystores(&state, &request, &parsed, &candidates, &export_count).await
}

/// The part of `DELETE /eth/v1/keystores` after the membership snapshot.
async fn delete_exported_keystores(
    state: &Arc<AppState>,
    request: &DeleteKeystoresRequest,
    parsed: &[Result<Pubkey, String>],
    candidates: &[Pubkey],
    export_count: &Arc<DeleteExportCount>,
) -> Result<Json<DeleteKeystoresResponse>, ApiError> {
    let existing_keys = export_count.members.as_slice();

    // Disable, then close the signing gate, then drain, then export, then
    // delete. Disable goes through `ValidatorManager::set_validator_enabled`
    // (the keymanager entry), which also cancels a pending enable task so a
    // failed delete cannot be turned back on. The gate close takes the
    // `TrackedKeys` lock, so it runs in the blocking task that holds the
    // count: the count cannot end before a close, and a late close cannot
    // quiesce a key that a later DELETE and re-import admitted. Drain `Ok`
    // means the slashable lock was free and the under-lock gate is closed —
    // not that non-slashable duties are idle. A drain timeout aborts before
    // export: nothing is migrated and nothing is deleted.
    let call_state = Arc::clone(state);
    let count = Arc::clone(export_count);
    let disabled = run_key_set_call(&state.remote_key_limits.calls, move || {
        let members = &count.members;
        for (at, pubkey) in members.iter().enumerate() {
            if let Err(e) = call_state.doppelganger.disable_for_delete(pubkey) {
                error!(error = %e, "failed to persist validator disable before delete");
                // Each key up to this one is disabled in memory. The signer must refuse these keys too.
                for disabled in &members[..=at] {
                    call_state.doppelganger.close_signing_for_delete(disabled);
                }
                return false;
            }
        }
        for pubkey in members {
            call_state.doppelganger.close_signing_for_delete(pubkey);
        }
        true
    })
    .await;
    match disabled {
        Ok(true) => {}
        Ok(false) => {
            return Err(ApiError::Internal(
                "validator disable was not persisted; no keystores deleted".into(),
            ));
        }
        Err(e) => {
            error!(
                task_id = %e.id(),
                kind = join_kind(&e),
                "validator disable task did not finish before delete"
            );
            return Err(ApiError::Internal(
                "validator disable was not persisted; no keystores deleted".into(),
            ));
        }
    }
    let mut timed_out: Vec<Pubkey> = Vec::new();
    for pubkey in existing_keys {
        match state.doppelganger.drain_for_delete(pubkey).await {
            Ok(()) => {}
            Err(err) => match err {
                QuiesceError::DrainTimedOut { .. } => {
                    if !timed_out.contains(pubkey) {
                        timed_out.push(*pubkey);
                    }
                }
            },
        }
    }
    if !timed_out.is_empty() {
        return Err(drain_timed_out(&timed_out));
    }

    // Export slashing protection BEFORE any deletions.
    //
    // The set is the membership snapshot plus every parsed, deduped pubkey
    // that is still neither loaded nor remote-registered. A key admitted
    // during the drain is loaded, so it is left out. A remote-only key and a
    // key of the gRPC remote signer are left out. An empty set still calls
    // the adapter so the response carries the node's genesis validators root.
    //
    // KM-1 (ADR-008): all-or-nothing over that set. If export_interchange
    // returns Err, abort the entire DELETE with HTTP 500 BEFORE touching any
    // keystore. An unrelated key that cannot be represented does not fail
    // this export. A requested key that cannot be represented does.
    let mut export_keys = existing_keys.to_vec();
    let mut seen: HashSet<Pubkey> = existing_keys.iter().copied().collect();
    for pubkey in candidates {
        if !seen.insert(*pubkey) {
            continue;
        }
        if state.keystore_manager.has_key(pubkey)
            || state.remote_key_manager.has_remote_key(pubkey)
            || state.remote_key_manager.has_grpc_remote_key(pubkey)
        {
            continue;
        }
        export_keys.push(*pubkey);
    }
    let exported = state
        .slashing_protection
        .export_interchange(&export_keys)
        .await
        .map_err(map_slashing_export_error)?;
    let slashing_protection = exported.json;
    let history: HashSet<Pubkey> = exported.with_history.into_iter().collect();

    // Now process deletions
    let mut results = Vec::with_capacity(request.pubkeys.len());
    for (i, parse_result) in parsed.iter().enumerate() {
        let pubkey_hex = &request.pubkeys[i];
        match parse_result {
            Ok(pubkey) => {
                // The gRPC remote signer has no call that removes a key, so
                // this DELETE cannot stop it from signing (#1233). The signer
                // signs through the gRPC signer also when a local copy
                // exists. Refused with no export entry, no disable and no
                // denylist write.
                if state.remote_key_manager.has_grpc_remote_key(pubkey) {
                    warn!(
                        pubkey = %TruncatedPubkey::new(pubkey_hex),
                        status = "error",
                        "refusing a gRPC remote signer key on keystores DELETE"
                    );
                    results.push(DeleteKeystoreResult {
                        status: DeleteStatus::Error,
                        message: DeleteKeystoreError::GrpcRemoteKey.to_string(),
                    });
                    continue;
                }
                // Admitted after the membership snapshot: not in the export.
                // Do not call `delete_keystore` (it would remove the key).
                // The adapter also refuses if this check loses the race.
                if !existing_keys.contains(pubkey) && state.keystore_manager.has_key(pubkey) {
                    results.push(DeleteKeystoreResult {
                        status: DeleteStatus::Error,
                        message: "key appeared after the slashing-protection export; not deleted"
                            .into(),
                    });
                    continue;
                }
                // Live remote check. A key that is remote and not loaded is
                // refused before `finish_delete`, including the second entry of
                // `[K, K]` after the local half of a local-and-remote key was
                // removed. The membership snapshot would still contain K and
                // would miss that entry.
                if !state.keystore_manager.has_key(pubkey)
                    && state.remote_key_manager.has_remote_key(pubkey)
                {
                    warn!(
                        pubkey = %TruncatedPubkey::new(pubkey_hex),
                        status = "error",
                        "refusing a remote-only key on keystores DELETE"
                    );
                    let refusal = if state.remote_key_manager.is_readonly_remote_key(pubkey) {
                        DeleteKeystoreError::ReadOnlyRemoteKey
                    } else {
                        DeleteKeystoreError::RemoteKey
                    };
                    results.push(DeleteKeystoreResult {
                        status: DeleteStatus::Error,
                        message: refusal.to_string(),
                    });
                    continue;
                }
                // A non-member left out of the export (remote at export time,
                // then deregistered during the await) is neither loaded nor
                // remote now. Removing its files would report a delete with
                // no interchange record.
                if !existing_keys.contains(pubkey)
                    && !export_keys.contains(pubkey)
                    && !state.keystore_manager.has_key(pubkey)
                    && !state.remote_key_manager.has_remote_key(pubkey)
                {
                    warn!(
                        pubkey = %TruncatedPubkey::new(pubkey_hex),
                        status = "error",
                        "refusing a key left out of the slashing-protection export"
                    );
                    results.push(DeleteKeystoreResult {
                        status: DeleteStatus::Error,
                        message: "not in the slashing-protection export; not deleted".into(),
                    });
                    continue;
                }
                // KM-2 (b)+(Finding 3): the adapter removes the keystore under
                // its `TrackedKeys` lock and, with that lock still held, runs
                // the token cancel (+ remove_validator / cancel_monitoring on
                // success) in `finish_delete`. An import cannot land between
                // the two. The adapter waits for `TrackedKeys` and unlinks and
                // fsyncs before `finish_delete` takes `state_lock`. It runs on
                // the blocking pool, to its end when the handler is dropped.
                let call_state = Arc::clone(state);
                let call_guard = Arc::clone(export_count);
                let key = *pubkey;
                let (config, delete_result) =
                    run_key_set_call(&state.remote_key_limits.calls, move || {
                        let members = &call_guard.members;
                        let mut config = ConfigRemoval::NotAttempted;
                        let deleted = call_state.keystore_manager.delete_exported_keystore_then(
                            &key,
                            members,
                            &mut |result| {
                                config = call_state.doppelganger.finish_delete(
                                    &key,
                                    ImportKind::Local,
                                    keystore_delete_touch(result),
                                );
                            },
                        );
                        (config, deleted)
                    })
                    .await
                    .unwrap_or_else(|e| {
                        (
                            ConfigRemoval::NotAttempted,
                            Err(DeleteKeystoreError::Io(task_failure("keystore delete", &e))),
                        )
                    });

                match delete_result {
                    Ok(present) => {
                        let status = delete_status(present, &config, history.contains(pubkey));
                        let message = if let ConfigRemoval::Failed(detail) = &config {
                            error!(
                                pubkey = %TruncatedPubkey::new(pubkey_hex),
                                error = %detail,
                                "validator config removal failed after keystore delete"
                            );
                            "validator config update failed".to_string()
                        } else {
                            warn!(
                                pubkey = %TruncatedPubkey::new(pubkey_hex),
                                status = delete_status_label(&status),
                                "Keystore delete result"
                            );
                            String::new()
                        };
                        results.push(DeleteKeystoreResult { status, message });
                    }
                    Err(e) => {
                        if matches!(e, DeleteKeystoreError::RemoteKey) {
                            warn!(
                                pubkey = %TruncatedPubkey::new(pubkey_hex),
                                status = "error",
                                "refusing a remote-only key on keystores DELETE"
                            );
                        }
                        if matches!(e, DeleteKeystoreError::GrpcRemoteKey) {
                            warn!(
                                pubkey = %TruncatedPubkey::new(pubkey_hex),
                                status = "error",
                                "refusing a gRPC remote signer key on keystores DELETE"
                            );
                        }
                        if matches!(e, DeleteKeystoreError::NotInThisExport) {
                            warn!(
                                pubkey = %TruncatedPubkey::new(pubkey_hex),
                                status = "error",
                                "refusing a key left out of the slashing-protection export"
                            );
                        }
                        // M-8: central mapper sanitizes Backend-class payloads.
                        let message = map_delete_keystore_item_error(&e);
                        results.push(DeleteKeystoreResult { status: DeleteStatus::Error, message });
                    }
                }
            }
            Err(e) => {
                // Pubkey-parse error — the value of `e` here is generated
                // server-side from caller input (parse_pubkey), so it is
                // BadRequest-class and safe to echo as-is.
                warn!(
                    pubkey = %TruncatedPubkey::new(pubkey_hex),
                    status = "error",
                    error = %e,
                    "Keystore delete result"
                );
                results
                    .push(DeleteKeystoreResult { status: DeleteStatus::Error, message: e.clone() });
            }
        }
    }

    Ok(Json(DeleteKeystoresResponse { data: results, slashing_protection }))
}

// --- Remote key handlers ---

pub async fn list_remote_keys(State(state): State<Arc<AppState>>) -> Json<ListRemoteKeysResponse> {
    let keys = state.remote_key_manager.list_remote_keys();
    let data: Vec<RemoteKeyEntry> = keys
        .into_iter()
        .map(|(pk, url)| RemoteKeyEntry {
            pubkey: format!("0x{}", hex::encode(pk)),
            url,
            readonly: state.remote_key_manager.is_readonly_remote_key(&pk),
        })
        .collect();

    info!(count = data.len(), "Listed remote keys");

    Json(ListRemoteKeysResponse { data })
}

pub async fn import_remote_keys(
    State(state): State<Arc<AppState>>,
    Json(request): Json<ImportRemoteKeysRequest>,
) -> Json<ImportRemoteKeysResponse> {
    let span = tracing::info_span!(
        "keymanager.import_remote_keys",
        keymanager.count = request.remote_keys.len(),
    );
    async move { import_remote_keys_inner(state, request).await }.instrument(span).await
}

async fn import_remote_keys_inner(
    state: Arc<AppState>,
    request: ImportRemoteKeysRequest,
) -> Json<ImportRemoteKeysResponse> {
    info!(count = request.remote_keys.len(), "Importing remote keys");

    let mut results = Vec::with_capacity(request.remote_keys.len());

    for key_import in &request.remote_keys {
        match parse_pubkey(&key_import.pubkey) {
            Ok(pubkey) => {
                // ISSUE-4.9 / L-9: re-resolve hostnames at request time and
                // validate against the private/reserved deny-list, defending
                // against DNS-rebinding attacks where the host passes startup
                // validation but resolves to a private IP at import time.
                if let Err(e) = url_validator::validate_remote_signer_url_runtime(
                    &key_import.url,
                    state.allow_insecure_remote_signer,
                    &state.remote_key_limits.dns,
                )
                .await
                {
                    let message = map_url_validation_error(e);
                    warn!(
                        pubkey = %TruncatedPubkey::new(&key_import.pubkey),
                        status = "error",
                        error = %message,
                        "Remote key import result"
                    );
                    results.push(ImportRemoteKeyResult {
                        status: ImportRemoteKeyStatus::Error,
                        message,
                    });
                    continue;
                }
                // SEC-2b: same enablement gate as local imports via
                // DoppelgangerLifecycle (ImportKind::Remote skips VM
                // registration; still starts monitoring + enable task). The
                // import and `on_import` run in one blocking task, so a client
                // disconnect cannot skip `on_import` after the key is added.
                let call_state = Arc::clone(&state);
                let url = key_import.url.clone();
                let imported = run_key_set_call(&state.remote_key_limits.calls, move || {
                    call_state
                        .remote_key_manager
                        .import_remote_key(pubkey, url)
                        .map(|()| call_state.doppelganger.on_import(pubkey, ImportKind::Remote))
                })
                .await
                .unwrap_or_else(|e| {
                    Err(ImportRemoteKeyError::Backend(task_failure("remote key import", &e)))
                });
                match imported {
                    Ok(lifecycle) => {
                        if let Err(e) = lifecycle {
                            error!(error = %e, "remote import lifecycle failed");
                            results.push(ImportRemoteKeyResult {
                                status: ImportRemoteKeyStatus::Error,
                                message: "remote import was not completed".into(),
                            });
                            continue;
                        }
                        info!(
                            pubkey = %TruncatedPubkey::new(&key_import.pubkey),
                            url = %RedactedUrl(&key_import.url),
                            status = "imported",
                            "Remote key import result"
                        );
                        results.push(ImportRemoteKeyResult {
                            status: ImportRemoteKeyStatus::Imported,
                            message: String::new(),
                        });
                    }
                    Err(ImportRemoteKeyError::Duplicate) => {
                        info!(
                            pubkey = %TruncatedPubkey::new(&key_import.pubkey),
                            status = "duplicate",
                            "Remote key import result"
                        );
                        results.push(ImportRemoteKeyResult {
                            status: ImportRemoteKeyStatus::Duplicate,
                            message: "key already exists".into(),
                        });
                    }
                    Err(e) => {
                        results.push(ImportRemoteKeyResult {
                            status: ImportRemoteKeyStatus::Error,
                            message: map_import_remote_key_item_error(e),
                        });
                    }
                }
            }
            Err(e) => {
                warn!(
                    pubkey = %TruncatedPubkey::new(&key_import.pubkey),
                    status = "error",
                    error = %e,
                    "Remote key import result"
                );
                results.push(ImportRemoteKeyResult {
                    status: ImportRemoteKeyStatus::Error,
                    message: e,
                });
            }
        }
    }

    Json(ImportRemoteKeysResponse { data: results })
}

pub async fn delete_remote_keys(
    State(state): State<Arc<AppState>>,
    Json(request): Json<DeleteRemoteKeysRequest>,
) -> Json<DeleteRemoteKeysResponse> {
    let span = tracing::info_span!(
        "keymanager.delete_remote_keys",
        keymanager.count = request.pubkeys.len(),
    );
    async move { delete_remote_keys_inner(state, request).await }.instrument(span).await
}

async fn delete_remote_keys_inner(
    state: Arc<AppState>,
    request: DeleteRemoteKeysRequest,
) -> Json<DeleteRemoteKeysResponse> {
    warn!(count = request.pubkeys.len(), "Deleting remote keys");

    let mut results = Vec::with_capacity(request.pubkeys.len());

    for pubkey_str in &request.pubkeys {
        match parse_pubkey(pubkey_str) {
            Ok(pubkey) => {
                // The adapter runs `finish_delete` under its `TrackedKeys`
                // lock, so an import cannot land between the removal and the
                // teardown. It waits for `TrackedKeys` before `finish_delete`
                // takes `state_lock`.
                let call_state = Arc::clone(&state);
                let delete_result = run_key_set_call(&state.remote_key_limits.calls, move || {
                    call_state.remote_key_manager.delete_remote_key_then(&pubkey, &mut |result| {
                        let touch = match result {
                            Ok(true) => ConfigTouch::Apply { keystore_present: true },
                            // Nothing changed: the key keeps its enable task.
                            Err(DeleteRemoteKeyError::ReadOnly) => ConfigTouch::Refused,
                            Ok(false) | Err(_) => ConfigTouch::Skip,
                        };
                        call_state.doppelganger.finish_delete(&pubkey, ImportKind::Remote, touch);
                    })
                })
                .await
                .unwrap_or_else(|e| {
                    Err(DeleteRemoteKeyError::Backend(task_failure("remote key delete", &e)))
                });
                match delete_result {
                    Ok(true) => {
                        warn!(
                            pubkey = %TruncatedPubkey::new(pubkey_str),
                            status = "deleted",
                            "Remote key delete result"
                        );
                        results.push(DeleteRemoteKeyResult {
                            status: DeleteRemoteKeyStatus::Deleted,
                            message: String::new(),
                        });
                    }
                    Ok(false) => {
                        warn!(
                            pubkey = %TruncatedPubkey::new(pubkey_str),
                            status = "not_found",
                            "Remote key delete result"
                        );
                        results.push(DeleteRemoteKeyResult {
                            status: DeleteRemoteKeyStatus::NotFound,
                            message: String::new(),
                        });
                    }
                    Err(e) => {
                        // M-8: Backend variant is sanitized by the central mapper.
                        let message = map_delete_remote_key_item_error(&e);
                        results.push(DeleteRemoteKeyResult {
                            status: DeleteRemoteKeyStatus::Error,
                            message,
                        });
                    }
                }
            }
            Err(e) => {
                warn!(
                    pubkey = %TruncatedPubkey::new(pubkey_str),
                    status = "error",
                    error = %e,
                    "Remote key delete result"
                );
                results.push(DeleteRemoteKeyResult {
                    status: DeleteRemoteKeyStatus::Error,
                    message: e,
                });
            }
        }
    }

    Json(DeleteRemoteKeysResponse { data: results })
}

// --- Fee Recipient ---

pub async fn get_fee_recipient(
    State(state): State<Arc<AppState>>,
    Path(pubkey_hex): Path<String>,
) -> Result<Json<FeeRecipientResponse>, ApiError> {
    let pubkey = parse_pubkey(&pubkey_hex).map_err(ApiError::BadRequest)?;
    let addr = state.config_manager.get_fee_recipient(&pubkey)?;
    Ok(Json(FeeRecipientResponse {
        data: FeeRecipientData {
            pubkey: format_pubkey(&pubkey),
            ethaddress: format!("0x{}", hex::encode(addr)),
        },
    }))
}

pub async fn set_fee_recipient(
    State(state): State<Arc<AppState>>,
    Path(pubkey_hex): Path<String>,
    Json(request): Json<SetFeeRecipientRequest>,
) -> Result<StatusCode, ApiError> {
    let pubkey = parse_pubkey(&pubkey_hex).map_err(ApiError::BadRequest)?;
    let addr = parse_eth_address(&request.ethaddress)?;
    if addr == [0u8; 20] {
        return Err(ApiError::BadRequest("fee recipient cannot be zero address".into()));
    }
    state.config_manager.set_fee_recipient(&pubkey, addr)?;
    Ok(StatusCode::ACCEPTED)
}

pub async fn delete_fee_recipient(
    State(state): State<Arc<AppState>>,
    Path(pubkey_hex): Path<String>,
) -> Result<StatusCode, ApiError> {
    let pubkey = parse_pubkey(&pubkey_hex).map_err(ApiError::BadRequest)?;
    state.config_manager.delete_fee_recipient(&pubkey)?;
    Ok(StatusCode::NO_CONTENT)
}

// --- Gas Limit ---

pub async fn get_gas_limit(
    State(state): State<Arc<AppState>>,
    Path(pubkey_hex): Path<String>,
) -> Result<Json<GasLimitResponse>, ApiError> {
    let pubkey = parse_pubkey(&pubkey_hex).map_err(ApiError::BadRequest)?;
    let gas_limit = state.config_manager.get_gas_limit(&pubkey)?;
    Ok(Json(GasLimitResponse {
        data: GasLimitData { pubkey: format_pubkey(&pubkey), gas_limit: gas_limit.to_string() },
    }))
}

pub async fn set_gas_limit(
    State(state): State<Arc<AppState>>,
    Path(pubkey_hex): Path<String>,
    Json(request): Json<SetGasLimitRequest>,
) -> Result<StatusCode, ApiError> {
    let pubkey = parse_pubkey(&pubkey_hex).map_err(ApiError::BadRequest)?;
    let limit = request
        .gas_limit
        .parse::<u64>()
        .map_err(|_| ApiError::BadRequest("invalid gas_limit: must be a numeric string".into()))?;
    if limit > i64::MAX as u64 {
        return Err(ApiError::BadRequest(
            "invalid gas_limit: must be <= i64::MAX so the validators file can store it".into(),
        ));
    }
    state.config_manager.set_gas_limit(&pubkey, limit)?;
    Ok(StatusCode::ACCEPTED)
}

pub async fn delete_gas_limit(
    State(state): State<Arc<AppState>>,
    Path(pubkey_hex): Path<String>,
) -> Result<StatusCode, ApiError> {
    let pubkey = parse_pubkey(&pubkey_hex).map_err(ApiError::BadRequest)?;
    state.config_manager.delete_gas_limit(&pubkey)?;
    Ok(StatusCode::NO_CONTENT)
}

// --- Graffiti ---

pub async fn get_graffiti(
    State(state): State<Arc<AppState>>,
    Path(pubkey_hex): Path<String>,
) -> Result<Json<GraffitiResponse>, ApiError> {
    let pubkey = parse_pubkey(&pubkey_hex).map_err(ApiError::BadRequest)?;
    let graffiti = state.config_manager.get_graffiti(&pubkey)?;
    Ok(Json(GraffitiResponse { data: GraffitiData { pubkey: format_pubkey(&pubkey), graffiti } }))
}

pub async fn set_graffiti(
    State(state): State<Arc<AppState>>,
    Path(pubkey_hex): Path<String>,
    Json(request): Json<SetGraffitiRequest>,
) -> Result<StatusCode, ApiError> {
    let pubkey = parse_pubkey(&pubkey_hex).map_err(ApiError::BadRequest)?;
    if request.graffiti.len() > 32 {
        return Err(ApiError::BadRequest("graffiti must be 32 bytes or less".into()));
    }
    state.config_manager.set_graffiti(&pubkey, &request.graffiti)?;
    Ok(StatusCode::ACCEPTED)
}

pub async fn delete_graffiti(
    State(state): State<Arc<AppState>>,
    Path(pubkey_hex): Path<String>,
) -> Result<StatusCode, ApiError> {
    let pubkey = parse_pubkey(&pubkey_hex).map_err(ApiError::BadRequest)?;
    state.config_manager.delete_graffiti(&pubkey)?;
    Ok(StatusCode::NO_CONTENT)
}

// --- Voluntary Exit ---

/// Route-level framing for voluntary-exit signing.
///
/// Both intents share one signing path: the signed exit is returned to the
/// caller and is **not** submitted to the beacon chain. Variants only select
/// the log line / operator-facing framing of the two public routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitIntent {
    /// `POST /eth/v1/validator/{pubkey}/voluntary_exit` — WARN log.
    ///
    /// Name reflects the eth-spec route framing ("voluntary exit requested");
    /// the API still only signs and returns the message.
    SignAndSubmit,
    /// `POST /rvc/v1/validator/{pubkey}/prepare_exit` — INFO log.
    SignOnly,
}

/// Static log message selected by [`ExitIntent`] (pure for unit tests).
pub(crate) fn exit_intent_log_message(intent: ExitIntent) -> &'static str {
    match intent {
        ExitIntent::SignAndSubmit => "Voluntary exit requested — THIS IS IRREVERSIBLE",
        ExitIntent::SignOnly => "Preparing pre-signed voluntary exit (not submitting)",
    }
}

/// Shared body for both exit routes. Does not submit to the beacon chain.
async fn handle_exit(
    State(state): State<Arc<AppState>>,
    Path(pubkey_hex): Path<String>,
    Query(query): Query<VoluntaryExitQuery>,
    intent: ExitIntent,
) -> Result<Json<VoluntaryExitResponse>, ApiError> {
    let pubkey = parse_pubkey(&pubkey_hex).map_err(ApiError::BadRequest)?;

    let epoch = query
        .epoch
        .map(|e| e.parse::<u64>())
        .transpose()
        .map_err(|_| ApiError::BadRequest("invalid epoch".into()))?;

    let exit_manager = state.exit_manager.as_ref().ok_or_else(|| {
        ApiError::Internal("voluntary exit not available: beacon node not configured".into())
    })?;

    let msg = exit_intent_log_message(intent);
    match intent {
        ExitIntent::SignAndSubmit => {
            warn!(pubkey = %pubkey_hex, epoch = ?epoch, "{}", msg);
        }
        ExitIntent::SignOnly => {
            info!(pubkey = %pubkey_hex, epoch = ?epoch, "{}", msg);
        }
    }

    let signed_exit = exit_manager.sign_voluntary_exit(&pubkey, epoch).await?;

    Ok(Json(VoluntaryExitResponse { data: signed_exit }))
}

/// Sign a voluntary exit and return it (does **not** submit to the beacon chain).
///
/// `POST /eth/v1/validator/{pubkey}/voluntary_exit`
///
/// Identical signing path and response shape to [`prepare_exit`]; differs only
/// in log level (WARN) and operator-facing framing. Submission of the returned
/// message is a separate operator step.
pub async fn sign_voluntary_exit(
    state: State<Arc<AppState>>,
    path: Path<String>,
    query: Query<VoluntaryExitQuery>,
) -> Result<Json<VoluntaryExitResponse>, ApiError> {
    handle_exit(state, path, query, ExitIntent::SignAndSubmit).await
}

/// Sign a voluntary exit and return it without submitting.
///
/// `POST /rvc/v1/validator/{pubkey}/prepare_exit`
///
/// Identical signing path and response shape to [`sign_voluntary_exit`]; differs
/// only in log level (INFO) and operator-facing framing.
pub async fn prepare_exit(
    state: State<Arc<AppState>>,
    path: Path<String>,
    query: Query<VoluntaryExitQuery>,
) -> Result<Json<VoluntaryExitResponse>, ApiError> {
    handle_exit(state, path, query, ExitIntent::SignOnly).await
}

/// HTTP 500. Pubkeys are truncated; the list itself is capped.
fn drain_timed_out(pubkeys: &[Pubkey]) -> ApiError {
    const SHOW: usize = 8;
    let shown: Vec<String> = pubkeys
        .iter()
        .take(SHOW)
        .map(|pk| {
            let hex = format!("0x{}", hex::encode(pk));
            TruncatedPubkey::new(&hex).to_string()
        })
        .collect();
    let mut list = shown.join(", ");
    let rest = pubkeys.len().saturating_sub(shown.len());
    if rest > 0 {
        list.push_str(&format!(", and {rest} more"));
    }
    tracing::error!(
        count = pubkeys.len(),
        pubkeys = %list,
        "DELETE aborted: signing drain timed out; no slashing-protection export and no keystores deleted"
    );
    ApiError::Internal(format!(
        "signing drain timed out; no keystores exported or deleted; timed-out pubkeys: {list}"
    ))
}

fn parse_pubkey(s: &str) -> Result<Pubkey, String> {
    eth_types::canonical::pubkey_hex::parse_pubkey_hex(s)
        .map(|pk| *pk.as_bytes())
        .map_err(|e| e.to_string())
}

/// Map one keystore-delete outcome to the keymanager status.
///
/// `present` is `delete_keystore`'s `Ok` flag: a loaded key was removed, or a
/// keystore file was unlinked. [`ConfigRemoval::Removed`] is a validators-file
/// row removed by this call. `has_history` is membership in the export's
/// `with_history` list. A partial failure is [`DeleteStatus::Error`].
fn delete_status(present: bool, config: &ConfigRemoval, has_history: bool) -> DeleteStatus {
    match config {
        ConfigRemoval::Failed(_) => DeleteStatus::Error,
        ConfigRemoval::Removed => DeleteStatus::Deleted,
        ConfigRemoval::Absent | ConfigRemoval::NotAttempted => {
            if present {
                DeleteStatus::Deleted
            } else if has_history {
                DeleteStatus::NotActive
            } else {
                DeleteStatus::NotFound
            }
        }
    }
}

fn delete_status_label(status: &DeleteStatus) -> &'static str {
    match status {
        DeleteStatus::Deleted => "deleted",
        DeleteStatus::NotActive => "not_active",
        DeleteStatus::NotFound => "not_found",
        DeleteStatus::Error => "error",
    }
}

pub(crate) fn parse_eth_address(s: &str) -> Result<[u8; 20], ApiError> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let bytes = hex::decode(s).map_err(|e| ApiError::BadRequest(format!("invalid hex: {e}")))?;
    let addr: [u8; 20] =
        bytes.try_into().map_err(|_| ApiError::BadRequest("address must be 20 bytes".into()))?;
    Ok(addr)
}

pub(crate) fn format_pubkey(pubkey: &[u8; 48]) -> String {
    format!("0x{}", hex::encode(pubkey))
}

/// Rate-limit window for `set_attesting_enabled`: 1 call per 60 seconds.
const ATTESTING_RATE_LIMIT_SECS: u64 = 60;

/// The [`ConfigTouch`] of a keystore removal.
fn keystore_delete_touch(result: &Result<bool, DeleteKeystoreError>) -> ConfigTouch {
    match result {
        // Absent keystore still drops a leftover config row.
        Ok(present) => ConfigTouch::Apply { keystore_present: *present },
        // An import finished after the checks. The enable task belongs to
        // that import.
        Err(
            DeleteKeystoreError::RemoteKey
            | DeleteKeystoreError::ReadOnlyRemoteKey
            | DeleteKeystoreError::GrpcRemoteKey
            | DeleteKeystoreError::NotInThisExport,
        ) => ConfigTouch::Refused,
        Err(_) => ConfigTouch::Skip,
    }
}

/// Run a key-set call on the blocking pool, in the caller's span, under a
/// permit of `limit`.
///
/// The keystore and remote adapters take the `TrackedKeys` lock, which a
/// keystore import holds across its secret and keystore writes. The wait for
/// the permit is async, so a request over the limit holds no blocking thread.
/// No lock is held while it waits. The blocking task owns the permit until the
/// call and its span exit have ended. The call runs to its end when the
/// handler is dropped, and a dropped handler does not release the permit
/// earlier.
async fn run_key_set_call<T: Send + 'static>(
    limit: &RemoteKeyCallLimit,
    call: impl FnOnce() -> T + Send + 'static,
) -> Result<T, tokio::task::JoinError> {
    let permit = Arc::clone(&limit.0)
        .acquire_owned()
        .await
        .expect("the key-set call semaphore is never closed");
    let span = tracing::Span::current();
    tokio::task::spawn_blocking(move || {
        let out = span.in_scope(call);
        drop(permit);
        out
    })
    .await
}

/// Log that the lifecycle step of a keystore import failed.
fn log_key_stays_disabled(pubkey: &Pubkey, error: &str) {
    error!(
        pubkey = %TruncatedPubkey::new(&format!("0x{}", hex::encode(pubkey))),
        error = %error,
        "imported key stays disabled; validators file update failed and a retry is a duplicate"
    );
}

/// `"<what> task <id> <kind>"` for a blocking task that did not finish, where
/// the kind is `cancelled` or `panicked`. The text of `err` can contain the
/// panic payload, thus it is not used.
fn task_failure(what: &str, err: &tokio::task::JoinError) -> String {
    format!("{what} task {} {}", err.id(), join_kind(err))
}

/// `"cancelled"` for a cancelled task, otherwise `"panicked"`.
fn join_kind(err: &tokio::task::JoinError) -> &'static str {
    if err.is_cancelled() {
        "cancelled"
    } else {
        "panicked"
    }
}

/// Rate-limit window for `import_keystores` (ISSUE-4.7 / L-7).
const IMPORT_KEYSTORES_WINDOW_SECS: u64 = 60;
/// Maximum allowed `import_keystores` calls per API token per window.
///
/// Each call may carry multiple keystores; the axum body limit bounds the
/// per-call decrypt cost, so this gates the per-token call rate.
const IMPORT_KEYSTORES_MAX_PER_WINDOW: usize = 10;

/// Compute the SHA-256 digest of a bearer token for use as a rate-limiter key.
///
/// The hashed digest is stored in `AppState::import_keystores_rate` so the raw
/// token value never sits in long-lived memory beyond the request scope.
fn hash_bearer_token(token: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    let out = hasher.finalize();
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&out);
    buf
}

/// Check the per-token rate limit for `import_keystores`.
///
/// On miss (no Authorization header / no Bearer prefix) the rate limiter is
/// skipped — auth middleware (`bearer_auth`) is what enforces the bearer
/// requirement; this check is layered defense, not a primary auth gate.
fn check_import_keystores_rate(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    let Some(token) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return Ok(());
    };

    let key = hash_bearer_token(token);
    let now = tokio::time::Instant::now();
    let window = std::time::Duration::from_secs(IMPORT_KEYSTORES_WINDOW_SECS);

    let mut map =
        state.import_keystores_rate.lock().expect("import_keystores rate-limit mutex poisoned");
    let history = map.entry(key).or_default();

    // Drop entries older than the window (rolling-window pruning).
    while let Some(front) = history.front() {
        if now.duration_since(*front) > window {
            history.pop_front();
        } else {
            break;
        }
    }

    if history.len() >= IMPORT_KEYSTORES_MAX_PER_WINDOW {
        // Retry-After: time until the oldest entry leaves the window.
        let oldest = history.front().copied().unwrap_or(now);
        let retry_after_secs = window.saturating_sub(now.duration_since(oldest)).as_secs().max(1);
        return Err(ApiError::RateLimited { retry_after_secs });
    }

    history.push_back(now);
    Ok(())
}

pub async fn set_attesting_enabled(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(request): Json<SetAttestingRequest>,
) -> Result<Json<SetAttestingResponse>, crate::error::ApiError> {
    // ── Rate limiting ────────────────────────────────────────────────────────
    {
        let mut last = state.last_set_attesting_enabled.lock().expect("rate-limit mutex poisoned");
        let now = tokio::time::Instant::now();
        if let Some(prev) = *last {
            let elapsed = now.duration_since(prev).as_secs();
            if elapsed < ATTESTING_RATE_LIMIT_SECS {
                let retry_after = ATTESTING_RATE_LIMIT_SECS - elapsed;
                return Err(crate::error::ApiError::RateLimited { retry_after_secs: retry_after });
            }
        }
        *last = Some(now);
    }

    // ── Audit log ────────────────────────────────────────────────────────────
    let caller_prefix = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| t.chars().take(8).collect::<String>())
        .unwrap_or_else(|| "<none>".to_string());

    info!(
        caller = %caller_prefix,
        requested = request.enabled,
        "set_attesting_enabled audit"
    );

    // ── Apply the change ─────────────────────────────────────────────────────
    let previous = state.attesting_enabled.swap(request.enabled, Ordering::Relaxed);
    let current = request.enabled;

    if previous && !current {
        warn!("Attestation duties disabled via API");
    } else if !previous && current {
        info!("Attestation duties re-enabled via API");
    }

    state.attesting_enabled_gauge.set(if current { 1.0 } else { 0.0 });

    Ok(Json(SetAttestingResponse { enabled: current }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn task_failure_gives_the_kind_and_id_of_a_panic_and_no_payload() {
        let err = tokio::task::spawn_blocking(|| panic!("sentinel-1168"))
            .await
            .expect_err("the task panics");
        assert_eq!(task_failure("x", &err), format!("x task {} panicked", err.id()));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn task_failure_tells_a_cancel_from_a_panic() {
        let handle = tokio::spawn(std::future::pending::<()>());
        handle.abort();
        let err = handle.await.expect_err("cancelled");
        assert_eq!(task_failure("x", &err), format!("x task {} cancelled", err.id()));
    }

    // --- parse_eth_address tests ---

    #[test]
    fn test_parse_eth_address_valid_with_prefix() {
        let addr = parse_eth_address("0xAbcF8e0d4e9587369b2301D0790347320302cc09").unwrap();
        assert_eq!(addr.len(), 20);
        assert_eq!(hex::encode(addr), "abcf8e0d4e9587369b2301d0790347320302cc09");
    }

    #[test]
    fn test_parse_eth_address_valid_without_prefix() {
        let addr = parse_eth_address("AbcF8e0d4e9587369b2301D0790347320302cc09").unwrap();
        assert_eq!(hex::encode(addr), "abcf8e0d4e9587369b2301d0790347320302cc09");
    }

    #[test]
    fn test_parse_eth_address_invalid_hex() {
        let result = parse_eth_address("0xZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_eth_address_wrong_length() {
        let result = parse_eth_address("0xabcdef");
        assert!(result.is_err());
    }

    // --- format_pubkey tests ---

    #[test]
    fn test_format_pubkey() {
        let mut pubkey = [0u8; 48];
        pubkey[0] = 0x93;
        pubkey[1] = 0x24;
        pubkey[47] = 0x4a;
        let formatted = format_pubkey(&pubkey);
        assert!(formatted.starts_with("0x"));
        assert_eq!(formatted.len(), 98); // 0x + 96 hex chars
        assert_eq!(&formatted[..6], "0x9324");
        assert!(formatted.ends_with("4a"));
    }

    #[test]
    fn test_exit_intent_selects_log_line() {
        assert_eq!(
            exit_intent_log_message(ExitIntent::SignAndSubmit),
            "Voluntary exit requested — THIS IS IRREVERSIBLE"
        );
        assert_eq!(
            exit_intent_log_message(ExitIntent::SignOnly),
            "Preparing pre-signed voluntary exit (not submitting)"
        );
        assert_ne!(
            exit_intent_log_message(ExitIntent::SignAndSubmit),
            exit_intent_log_message(ExitIntent::SignOnly)
        );
    }

    /// RF3-15: keymanager now accepts uppercase `0X` via canonical parse.
    #[test]
    fn test_keymanager_accepts_uppercase_0x_pubkey() {
        let bare = "ab".repeat(48);
        let pk = parse_pubkey(&format!("0X{bare}")).expect("0X-prefixed pubkey must parse");
        assert_eq!(pk, [0xabu8; 48]);
    }

    /// RF3-15: shared case table — bare / 0x / 0X / mixed hex accepted; doubles,
    /// wrong length, and non-hex rejected.
    #[test]
    fn test_parse_pubkey_shared_case_table() {
        let bare = "cd".repeat(48);
        let expected = [0xcdu8; 48];
        for s in [
            bare.clone(),
            format!("0x{bare}"),
            format!("0X{bare}"),
            format!("0x{}", bare.to_uppercase()),
            format!("0X{}", bare.to_uppercase()),
        ] {
            assert_eq!(parse_pubkey(&s).unwrap(), expected, "input={s}");
        }
        assert!(parse_pubkey(&format!("0x0x{bare}")).is_err());
        assert!(parse_pubkey(&format!("0x0X{bare}")).is_err());
        assert!(parse_pubkey(&format!("0X0x{bare}")).is_err());
        assert!(parse_pubkey(&format!("0x{}", "ab".repeat(47))).is_err());
        assert!(parse_pubkey(&format!("0x{}", "zz".repeat(48))).is_err());
    }

    /// A remote import whose lifecycle persist fails must not report imported.
    #[tokio::test]
    async fn test_remote_import_surfaces_lifecycle_error() {
        use std::time::Duration;

        use crate::traits::{
            DeleteRemoteKeyError, DoppelgangerMonitor, ExportedInterchange, ImportRemoteKeyError,
            RemoteKeyManager, SlashingProtection, SlashingProtectionError, ValidatorConfigManager,
        };
        use crate::types::RemoteKeyImport;

        struct EmptyKeys;
        #[async_trait::async_trait]
        impl KeystoreManager for EmptyKeys {
            fn list_keys(&self) -> Vec<Pubkey> {
                Vec::new()
            }
            fn has_key(&self, _: &Pubkey) -> bool {
                false
            }
            async fn import_keystore(
                &self,
                _: &str,
                _: &str,
            ) -> Result<Pubkey, crate::traits::ImportKeystoreError> {
                Ok([0u8; 48])
            }
            fn delete_keystore(
                &self,
                _: &Pubkey,
            ) -> Result<bool, crate::traits::DeleteKeystoreError> {
                Ok(false)
            }
        }
        struct EmptySlash;
        #[async_trait::async_trait]
        impl SlashingProtection for EmptySlash {
            async fn import_interchange(&self, _: &str) -> Result<(), SlashingProtectionError> {
                Ok(())
            }
            async fn export_interchange(
                &self,
                _: &[Pubkey],
            ) -> Result<ExportedInterchange, SlashingProtectionError> {
                Ok(ExportedInterchange { json: "{}".into(), with_history: Vec::new() })
            }
        }
        struct OkRemote;
        impl RemoteKeyManager for OkRemote {
            fn list_remote_keys(&self) -> Vec<(Pubkey, String)> {
                Vec::new()
            }
            fn has_remote_key(&self, _: &Pubkey) -> bool {
                false
            }
            fn import_remote_key(&self, _: Pubkey, _: String) -> Result<(), ImportRemoteKeyError> {
                Ok(())
            }
            fn delete_remote_key(&self, _: &Pubkey) -> Result<bool, DeleteRemoteKeyError> {
                Ok(false)
            }
        }
        struct NoConfig;
        impl ValidatorConfigManager for NoConfig {
            fn get_fee_recipient(&self, _: &Pubkey) -> Result<[u8; 20], ApiError> {
                Err(ApiError::Internal("unused".into()))
            }
            fn set_fee_recipient(&self, _: &Pubkey, _: [u8; 20]) -> Result<(), ApiError> {
                Err(ApiError::Internal("unused".into()))
            }
            fn delete_fee_recipient(&self, _: &Pubkey) -> Result<(), ApiError> {
                Err(ApiError::Internal("unused".into()))
            }
            fn get_gas_limit(&self, _: &Pubkey) -> Result<u64, ApiError> {
                Err(ApiError::Internal("unused".into()))
            }
            fn set_gas_limit(&self, _: &Pubkey, _: u64) -> Result<(), ApiError> {
                Err(ApiError::Internal("unused".into()))
            }
            fn delete_gas_limit(&self, _: &Pubkey) -> Result<(), ApiError> {
                Err(ApiError::Internal("unused".into()))
            }
            fn get_graffiti(&self, _: &Pubkey) -> Result<String, ApiError> {
                Err(ApiError::Internal("unused".into()))
            }
            fn set_graffiti(&self, _: &Pubkey, _: &str) -> Result<(), ApiError> {
                Err(ApiError::Internal("unused".into()))
            }
            fn delete_graffiti(&self, _: &Pubkey) -> Result<(), ApiError> {
                Err(ApiError::Internal("unused".into()))
            }
        }
        struct NoVm;
        impl ValidatorManager for NoVm {
            fn add_validator(&self, _: Pubkey, _: bool) -> Result<(), String> {
                Ok(())
            }
            fn remove_validator(&self, _: &Pubkey) -> Result<bool, String> {
                Ok(false)
            }
            fn set_validator_enabled(&self, _: &Pubkey, _: bool) -> Result<(), String> {
                Ok(())
            }
        }
        struct NoMonitor;
        impl DoppelgangerMonitor for NoMonitor {
            fn start_monitoring(&self, _: Pubkey) {}
            fn stop_monitoring(&self, _: &Pubkey) {}
            fn is_doppelganger_safe(&self, _: &Pubkey) -> bool {
                true
            }
        }
        let vm: Arc<dyn ValidatorManager> = Arc::new(NoVm);
        let doppelganger = Arc::new(DoppelgangerLifecycle::new(
            Duration::ZERO,
            Arc::new(NoMonitor),
            Arc::clone(&vm),
        ));
        doppelganger.arm_import_failure();
        let state = Arc::new(AppState {
            keystore_manager: Arc::new(EmptyKeys),
            slashing_protection: Arc::new(EmptySlash),
            validator_manager: vm,
            doppelganger,
            remote_key_manager: Arc::new(OkRemote),
            config_manager: Arc::new(NoConfig),
            exit_manager: None,
            allow_insecure_remote_signer: false,
            attesting_enabled: Arc::new(AtomicBool::new(true)),
            attesting_enabled_gauge: common_metrics::Gauge::new("attesting_enabled", "test")
                .expect("gauge"),
            last_set_attesting_enabled: Mutex::new(None),
            import_keystores_rate: Mutex::new(HashMap::new()),
            remote_key_limits: Default::default(),
        });
        let mut pubkey = [0u8; 48];
        pubkey[0] = 1;
        let Json(resp) = import_remote_keys(
            State(state),
            Json(ImportRemoteKeysRequest {
                remote_keys: vec![RemoteKeyImport {
                    pubkey: format!("0x{}", hex::encode(pubkey)),
                    url: "https://8.8.8.8:9000".into(),
                }],
            }),
        )
        .await;
        assert_eq!(resp.data.len(), 1);
        assert_eq!(
            resp.data[0].status,
            ImportRemoteKeyStatus::Error,
            "a failed remote import must not be reported as imported"
        );
    }

    #[test]
    fn delete_status_maps_each_outcome() {
        let removed = ConfigRemoval::Removed;
        let absent = ConfigRemoval::Absent;
        let not_attempted = ConfigRemoval::NotAttempted;
        let failed = ConfigRemoval::Failed("disk".into());
        // present, config, history, expected. Expectations are literals so a
        // change to `delete_status` cannot update the oracle with it.
        let cases = [
            (true, &removed, true, DeleteStatus::Deleted),
            (true, &removed, false, DeleteStatus::Deleted),
            (false, &removed, true, DeleteStatus::Deleted),
            (false, &removed, false, DeleteStatus::Deleted),
            (true, &absent, true, DeleteStatus::Deleted),
            (true, &absent, false, DeleteStatus::Deleted),
            (true, &not_attempted, true, DeleteStatus::Deleted),
            (true, &not_attempted, false, DeleteStatus::Deleted),
            (false, &absent, true, DeleteStatus::NotActive),
            (false, &not_attempted, true, DeleteStatus::NotActive),
            (false, &absent, false, DeleteStatus::NotFound),
            (false, &not_attempted, false, DeleteStatus::NotFound),
            (true, &failed, true, DeleteStatus::Error),
            (true, &failed, false, DeleteStatus::Error),
            (false, &failed, true, DeleteStatus::Error),
            (false, &failed, false, DeleteStatus::Error),
        ];
        for (present, config, has_history, expected) in cases {
            assert_eq!(
                delete_status(present, config, has_history),
                expected,
                "present={present} history={has_history} config={config:?}"
            );
        }
    }
}
