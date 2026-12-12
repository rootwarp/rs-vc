//! Block-proposal phase methods for [`DutyOrchestrator`].
//!
//! # Relocation (RF6-28 / F121)
//!
//! These methods previously lived in `coordinator/mod.rs`. They remain an
//! inherent `impl DutyOrchestrator` block (second impl on the same type) so
//! this is a **pure move**: no new trait, no injected seam, no constructor or
//! field-type changes. Field visibility is `pub(crate)` only where a sibling
//! module must read them — the construction path is unchanged.
//!
//! # Future `BlockProposalService` (go/no-go)
//!
//! A full service extraction is **out of scope** here and would be a separate
//! issue. Sketch for that follow-up:
//!
//! | Would take (owned / `Arc` clones) | Seam to inject |
//! |----------------------------------|----------------|
//! | `BlockService<SignerService, B>` | already a service — move ownership out of orchestrator |
//! | `Arc<DutyTracker>` | proposer-duty lookup |
//! | `PubkeyMap` | resolve BN duty pubkey → local key |
//! | `Arc<ValidatorStore>` | D-3 doppelganger / `is_signing_enabled` |
//! | `Arc<CircuitBreakerState>` + metrics helper | builder miss/success accounting |
//! | `OrchestratorConfig` timeouts | produce+publish timeout envelope |
//!
//! Call site today is a single phase in the slot loop
//! (`maybe_propose_block(slot, epoch, &ctx, proposal_deadline)`). A service would expose that same
//! entry point; the orchestrator would hold `block_proposal: BlockProposalService`
//! instead of calling an inherent method. Do **not** introduce the service until
//! a second caller or a test-double seam justifies the plumbing cost.

use tracing::{error, info, warn};

use block_service::{proposal_outcome, BeaconBlockClient};
use bn_manager::AttestationSubmitter;
use eth_types::Slot;
use metrics::definitions::{
    RVC_BUILDER_CIRCUIT_BREAKER_TRIPS_TOTAL, RVC_BUILDER_CONSECUTIVE_MISSES,
    RVC_BUILDER_EPOCH_MISSES,
};
use signer::CircuitBreakerState;
use timing::SlotClock;

use super::coordinator::DutyOrchestrator;
use super::slot_context::SlotContext;
use super::utils;

/// Sets the builder miss gauges from `breaker`.
pub(crate) fn publish_circuit_breaker_metrics(breaker: &CircuitBreakerState) {
    RVC_BUILDER_CONSECUTIVE_MISSES.set(breaker.consecutive_misses() as i64);
    RVC_BUILDER_EPOCH_MISSES.set(breaker.epoch_misses() as i64);
}

impl<C, S, B> DutyOrchestrator<C, S, B>
where
    C: SlotClock + 'static,
    S: AttestationSubmitter + 'static,
    B: BeaconBlockClient + 'static,
{
    fn inc_proposal_outcome(&self, outcome: &str) {
        self.block_service.metrics().proposals().with_label_values(&[outcome]).inc();
    }

    #[tracing::instrument(name = "orchestrator.maybe_propose_block", level = "debug", skip_all, fields(slot = slot, epoch = epoch))]
    pub(crate) async fn maybe_propose_block(
        &self,
        slot: Slot,
        epoch: u64,
        ctx: &SlotContext,
        proposal_deadline: Option<tokio::time::Instant>,
    ) {
        let proposer_duty = match self.duty_tracker.get_proposer_duty(slot).await {
            Some(duty) => duty,
            None => return,
        };

        // Check if the proposer is one of our validators
        let pubkey = match utils::find_pubkey(&self.pubkey_map, &proposer_duty.pubkey) {
            Some(pk) => pk,
            None => return,
        };

        // D-3: per-validator doppelganger gate (mirrors attestation.rs M-12 check).
        // Skip block proposal for validators still inside the post-import
        // doppelganger window (`enabled = false`).
        {
            let pk_bytes = pubkey.to_bytes();
            if !self.validator_store.is_signing_enabled(&pk_bytes) {
                warn!(
                    slot,
                    pubkey = %observability::logging::TruncatedPubkey::new(&proposer_duty.pubkey),
                    "Skipping block proposal: validator is inside the \
                     post-import doppelganger window (D-3)"
                );
                return;
            }
        }

        // H-4: validator_index was parsed when the proposer duty entered the cache.
        let expected_proposer_index = proposer_duty.validator_index;

        let proposal_closed = self
            .beacon
            .duty_fence()
            .map(|fence| {
                super::slot_context::admission_blocks(
                    signer::SigningDuty::RandaoReveal,
                    &[&fence, &ctx.fence],
                )
            })
            .unwrap_or(true);
        if proposal_closed {
            warn!(slot, "skipping block proposal: beacon node admission revoked");
            return;
        }

        info!(slot, validator_index = %proposer_duty.validator_index, "Proposing block");

        // The outer timeout is the block-production allowance, and also the
        // time left in the slot when that is shorter. `proposal_deadline` is
        // forwarded only into proposer-pool block production. The coordinator
        // arms it at the slot end before parent capture; this function does
        // not recompute it. Each block publish keeps the `block_publication`
        // budget of the pool, and it also stops `PUBLISH_DEADLINE_MARGIN`
        // before the outer timeout. A builder publish still in flight is then
        // a builder miss, not an outer timeout. A publish that starts after
        // that deadline runs without it, and only the outer timeout can end
        // it. Attestation, sync, and aggregate publication are not capped
        // here; they keep slot end plus 500 ms. When `proposal_deadline` is
        // set, V3 produce arms its fallback and its outer wait at the earlier
        // of (produce start + budget + 250 ms) and that instant. The cap is a
        // tokio timeout, with the same poll order as the timeout below: when
        // the runtime is responsive the wait ends at that earlier instant, and
        // under scheduler lag a result that is already ready can still be
        // returned.
        let remaining =
            self.clock.time_until_slot(slot.saturating_add(1)).unwrap_or(std::time::Duration::ZERO);
        let allowance = block_proposal_allowance(&self.config.timeouts).min(remaining);
        let start = tokio::time::Instant::now();
        let deadlines = block_service::ProposalDeadlines {
            produce: proposal_deadline,
            publish: Some(start + allowance.saturating_sub(PUBLISH_DEADLINE_MARGIN)),
        };
        match tokio::time::timeout_at(
            start + allowance,
            self.block_service.propose_block_until(
                slot,
                &pubkey,
                expected_proposer_index,
                ctx.expected_parents,
                deadlines,
                &ctx.fence,
            ),
        )
        .await
        {
            Ok(Ok(result)) => {
                // Only a builder-path publish resets the breaker. A local
                // success, including a fallback after a blinded failure, says
                // nothing about the relay.
                if result.builder_path {
                    let was_tripped = self.circuit_breaker.is_tripped();
                    self.circuit_breaker.record_success();
                    publish_circuit_breaker_metrics(&self.circuit_breaker);
                    if was_tripped && !self.circuit_breaker.is_tripped() {
                        info!(slot, "Builder circuit breaker reset after successful proposal");
                    }
                }
                self.inc_proposal_outcome(proposal_outcome::SUCCESS);
                info!(
                    slot,
                    blinded = result.is_blinded,
                    consensus_version = %result.consensus_version,
                    "Block proposed successfully"
                );
            }
            Ok(Err(e)) => {
                // H-3: only record a miss when the failure originated from the
                // builder path.  Signer errors, BN errors on the local-only
                // path (boost = 0), and validation failures must not trip the
                // builder circuit breaker.
                let is_builder_failure = matches!(
                    e,
                    block_service::BlockServiceError::BuilderFailure(_)
                        | block_service::BlockServiceError::BuilderOnly(_)
                );
                if is_builder_failure {
                    let was_tripped = self.circuit_breaker.is_tripped();
                    self.circuit_breaker.record_miss();
                    publish_circuit_breaker_metrics(&self.circuit_breaker);
                    if !was_tripped && self.circuit_breaker.is_tripped() {
                        RVC_BUILDER_CIRCUIT_BREAKER_TRIPS_TOTAL.inc();
                        warn!(slot, "Builder circuit breaker tripped");
                    }
                }
                self.inc_proposal_outcome(proposal_outcome::FAILED);
                error!(
                    slot,
                    epoch,
                    error = %e,
                    "Failed to propose block"
                );
            }
            Err(_) => {
                // Outer timeout. Produce or signing was still running, or a
                // publish started after its publish deadline had passed, so
                // `publish_until` did not arm that deadline. Do not record a
                // miss: a slow produce or signer, or a publish with no time
                // left, should not disable MEV for a full epoch (H-3).
                self.inc_proposal_outcome(proposal_outcome::FAILED);
                error!(
                    slot,
                    epoch,
                    timeout_ms = allowance.as_millis() as u64,
                    "Block proposal timed out after {}ms",
                    allowance.as_millis()
                );
            }
        }
    }
}

/// The publish deadline ends this long before the outer proposal timeout.
///
/// A builder publish still in flight then fails inside the proposal as a
/// builder failure, and the breaker counts it. The outer timeout cannot tell
/// which step was in flight, so it records no miss.
const PUBLISH_DEADLINE_MARGIN: std::time::Duration = std::time::Duration::from_millis(50);

/// Produce budget, plus the beacon-node backstop, plus publish.
///
/// The backstop is the same 250 ms [`bn_manager::BACKSTOP_MARGIN`] that
/// `produce_block_v3` adds so a block already in hand is not cancelled.
/// Publication is not asked to absorb that margin.
fn block_proposal_allowance(timeouts: &bn_manager::OperationTimeouts) -> std::time::Duration {
    timeouts
        .block_production
        .saturating_add(bn_manager::BACKSTOP_MARGIN)
        .saturating_add(timeouts.block_publication)
}

#[cfg(test)]
mod allowance_tests {
    use super::block_proposal_allowance;
    use bn_manager::OperationTimeouts;

    #[test]
    fn proposal_timeout_includes_the_backstop_margin() {
        let timeouts = OperationTimeouts::default();
        let allowance = block_proposal_allowance(&timeouts);
        assert_eq!(bn_manager::BACKSTOP_MARGIN, std::time::Duration::from_millis(250));
        assert_eq!(
            allowance,
            timeouts.block_production + bn_manager::BACKSTOP_MARGIN + timeouts.block_publication
        );
        assert!(allowance > timeouts.block_production + timeouts.block_publication);
    }
}

#[cfg(test)]
mod tests;
