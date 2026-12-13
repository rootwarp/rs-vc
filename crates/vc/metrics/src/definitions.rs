//! Shared label vocabularies.
//!
//! Each family lives in its owning crate (ARCH-6h).

/// Orchestrator slot processing result label values.
pub mod orchestrator_result {
    pub const SUCCESS: &str = "success";
    pub const FAILED: &str = "failed";
    pub const NO_DUTIES: &str = "no_duties";
}

/// `cache` label values for deprecated `rvc_slot_phase_block_start_offset_ms`.
///
/// Prefer `rvc_slot_phase_offset_ms{phase="block"}` (AQ-7 / #611).
pub mod slot_phase_cache {
    pub const WARM: &str = "warm";
    pub const COLD: &str = "cold";
}

/// `phase` label values for `rvc_slot_phase_late_total`.
pub mod slot_phase_late {
    pub const ATTESTATION: &str = "attestation";
    pub const SYNC_MESSAGE: &str = "sync_message";
    pub const AGGREGATE: &str = "aggregate";
    pub const CONTRIBUTION: &str = "contribution";
    pub const PAYLOAD_ATTESTATION: &str = "payload_attestation";
}

/// `phase` label values for `rvc_slot_phase_offset_ms`.
pub mod slot_phase_offset {
    pub const BLOCK: &str = "block";
    pub const ATTESTATION: &str = "attestation";
    pub const SYNC_MESSAGE: &str = "sync_message";
    pub const AGGREGATE: &str = "aggregate";
    pub const CONTRIBUTION: &str = "contribution";
    pub const PAYLOAD_ATTESTATION: &str = "payload_attestation";
    /// Every label the histogram records. Registration and the coordinator
    /// suite both walk this list.
    pub const ALL: &[&str] =
        &[BLOCK, ATTESTATION, SYNC_MESSAGE, AGGREGATE, CONTRIBUTION, PAYLOAD_ATTESTATION];
}

/// `outcome` label values for `rvc_task_exits_total`.
pub mod task_exit_outcome {
    pub const OK: &str = "ok";
    pub const PANIC: &str = "panic";
    pub const CANCELLED: &str = "cancelled";
    pub const ERROR: &str = "error";
    /// Children force-registered at process init so scrapes see them at zero.
    pub const ALL: &[&str] = &[OK, PANIC, CANCELLED, ERROR];
}

/// Production TaskExecutor task names force-registered for
/// `rvc_task_exits_total` zero children (DSR-2.4 / A-A5 ≈13 × 3).
pub mod task_exit_tasks {
    pub const ALL: &[&str] = &[
        "metrics_server",
        "monitoring_push",
        "proposer_config_refresh",
        "bn.sse",
        "bn.sse.cancel",
        "bn.sync_monitor",
        "bn.sync_monitor.cancel",
        "slashing_monitor",
        "duty_orchestrator",
        "liveness_loop",
        "index.resolve",
        "keymanager_api",
        "secret_provider_refresh",
    ];
}

/// `reason` label values for `rvc_slot_context_parent_fallback_total`.
///
/// Each reason other than `walk_back_exhausted` turns the parent filter off
/// for that slot. One slot can count two reasons: `walk_back_exhausted`, and
/// then a reason for the `head` fallback (for example `unconfirmed`).
pub mod slot_context_parent_fallback {
    pub const WALK_BACK_EXHAUSTED: &str = "walk_back_exhausted";
    /// No beacon node gave a header, one or more gave an error, and the error
    /// of the lowest node index is a parse error (for example an optimistic header).
    pub const UNCHECKED_PARSE: &str = "unchecked_parse";
    /// The same, but that error is not a parse error (for example a timeout).
    /// Also a confirmed 404 for `head`.
    pub const UNCHECKED_ERROR: &str = "unchecked_error";
    /// One or more beacon nodes gave a header, but not enough agreed. Also too
    /// few 404s when no node gave an error.
    pub const UNCONFIRMED: &str = "unconfirmed";
    /// The whole t=0 capture passed the pre-proposal deadline.
    pub const CAPTURE_TIMEOUT: &str = "capture_timeout";
}

/// `reason` label values for `rvc_slot_context_head_fallback_total`.
pub mod slot_context_head_fallback {
    /// A head event for the slot arrived, but no beacon node gave its root in time.
    pub const HEAD_EVENT: &str = "head_event";
    /// No head event for the slot, for example a skipped slot.
    pub const NO_HEAD_EVENT: &str = "no_head_event";
    pub const ALL: &[&str] = &[HEAD_EVENT, NO_HEAD_EVENT];
}

/// `phase` label values for `rvc_sync_committee_skipped_total`.
pub mod sync_committee_skip_phase {
    pub const MESSAGES: &str = "messages";
    pub const CONTRIBUTIONS: &str = "contributions";
}

/// `reason` label values for `rvc_sync_committee_skipped_total`.
pub mod sync_committee_skip_reason {
    pub const NO_HEAD_ROOT: &str = "no_head_root";
    pub const BN_REVOKED: &str = "bn_revoked";
}

/// `reason` label values for `rvc_payload_attestation_skipped_total`.
pub mod payload_attestation_skip_reason {
    pub const NO_DATA: &str = "no_data";
}

/// `outcome` label values for `rvc_pre_proposal_cold_fetch_*`.
pub mod pre_proposal_cold_fetch {
    pub const HIT: &str = "hit";
    pub const MISS: &str = "miss";
    pub const TIMEOUT: &str = "timeout";
}

/// `source` label values for `rvc_attestation_trigger_total`.
pub mod attestation_trigger_source {
    pub const TIMER: &str = "timer";
    pub const HEAD_EVENT: &str = "head_event";
}
