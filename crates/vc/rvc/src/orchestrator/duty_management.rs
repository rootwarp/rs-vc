use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures::stream::{self, StreamExt};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

use crate::metrics::RvcMetrics;
use beacon::{
    BeaconCommitteeSubscription, BeaconError, ProposerPreparation, SyncCommitteeSubscription,
};
use bn_manager::BeaconNodeClient;
use duty_tracker::{DutyTracker, DutyTrackerError};
use eth_types::{ForkName, Slot};
use observability::logging::TruncatedPubkey;
use signer::{is_aggregator, SignerError, SignerService, ValidatorSigner};
use timing::SLOTS_PER_EPOCH;

use super::coordinator::{OrchestratorConfig, PubkeyMap};
use super::error::OrchestratorError;
use super::selection_proofs::{SelectionProofCache, SelectionProofError};
use super::utils::{self, TimedOutcome};
use crate::pubkey_index::{parse_pubkey_bytes, RegistryFreshness, SharedPubkeyIndexRegistry};

/// Number of epochs in a single sync committee period.
pub(crate) const EPOCHS_PER_SYNC_COMMITTEE_PERIOD: u64 = 256;

/// The last epochs of a sync-committee period that need the duties of the
/// next period: the warm-up prefetches them, and the epoch-boundary runner
/// subscribes the next committee in these epochs.
pub(crate) const PREFETCH_LOOKAHEAD: u64 = 4;

/// The prepare POST, as timed and as named by a timeout.
const PROPOSER_PREPARATION: &str = "proposer_preparation";

/// The committee-subscription POST, as timed and as named by a timeout.
const COMMITTEE_SUBSCRIPTION: &str = "committee_subscription";

/// The maximum number of committee subscriptions in one POST. Each consensus
/// client accepts this size.
const SUBSCRIPTION_CHUNK: usize = 512;

/// The maximum number of subscription selection proofs that sign at the same
/// time. A lower `dispatch_limits.concurrency` sets a lower cap.
const SUBSCRIPTION_SIGNS: usize = 32;

/// The maximum number of subscription chunk POSTs in flight at the same time:
/// the broadcast permits of one beacon node (RSA B4).
const SUBSCRIPTION_CHUNKS_IN_FLIGHT: usize = bn_manager::MAX_INFLIGHT_PER_BN;

/// How a [`DutyManagementService::prepare_proposers`] call that met no error ended.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum PrepareOutcome {
    /// The epoch needs no further send: Gloas, no local key, or a POST that
    /// covered every local key.
    Complete,
    /// The keys with a validator index were POSTed; `unresolved` have none yet.
    Partial { unresolved: usize },
    /// No local key has a validator index yet, so nothing was sent.
    NoIndices,
    /// The registry was stale, or its token moved while preparing; no POST
    /// was made, or the POST may have carried indices from before a
    /// revocation.
    Stale,
}

/// Why the owner of a subscription's selection proof did not sign.
enum SubscriptionProofSkip {
    /// The store gate closed after the first check, for example while the
    /// caller waited for another owner.
    Disabled,
    Failed(SignerError),
}

/// The result of a subscription pass that read its duties before a
/// revocation. It logs the WARN event first. `count` is the number of
/// subscriptions that the call does not send.
fn revoked_after_the_duty_read(epoch: u64, count: usize) -> OrchestratorError {
    warn!(
        count,
        epoch,
        "Committee subscriptions not sent: beacon node admission revoked after the duty read"
    );
    OrchestratorError::Beacon(beacon::BeaconError::RevokedInFlight)
}

/// The fields of a committee subscription that a beacon node accepted.
/// `BeaconCommitteeSubscription` has no `Hash`.
type SubscriptionKey = (String, String, String, String, bool);

/// For each epoch: the revocation watch of the pass that made the entry, and
/// the subscriptions that a beacon node accepted (self-check S5).
type AcceptedSubscriptions = HashMap<u64, (beacon::DutyFence, HashSet<SubscriptionKey>)>;

fn subscription_key(subscription: &BeaconCommitteeSubscription) -> SubscriptionKey {
    let s = subscription.clone();
    (s.validator_index, s.committee_index, s.committees_at_slot, s.slot, s.is_aggregator)
}

/// [`PrepareOutcome::Stale`] with no POST: the indices wait for a re-check.
fn deferred_preparation(epoch: u64) -> PrepareOutcome {
    info!(
        epoch,
        "Deferring proposer preparation: validator indices are being re-checked after a beacon-node revocation"
    );
    PrepareOutcome::Stale
}

pub(crate) struct DutyManagementService {
    signer: Arc<SignerService>,
    beacon: Arc<dyn BeaconNodeClient>,
    duty_tracker: Arc<DutyTracker>,
    validator_store: Arc<validator_store::ValidatorStore>,
    pubkey_map: PubkeyMap,
    /// Shared pubkey → validator-index registry (O(1) prepare_proposers).
    pubkey_index: SharedPubkeyIndexRegistry,
    config: OrchestratorConfig,
    /// Tracks which sync committee periods have been prefetched to ensure idempotency.
    prefetched_periods: RwLock<HashSet<u64>>,
    /// The selection proofs that aggregation uses too.
    selection_proofs: Arc<SelectionProofCache>,
    /// The accepted subscriptions of each epoch whose last pass did not
    /// complete. A retry sends only the other subscriptions (self-check S5).
    accepted_subscriptions: parking_lot::Mutex<AcceptedSubscriptions>,
    metrics: RvcMetrics,
}

impl DutyManagementService {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        signer: Arc<SignerService>,
        beacon: Arc<dyn BeaconNodeClient>,
        duty_tracker: Arc<DutyTracker>,
        validator_store: Arc<validator_store::ValidatorStore>,
        pubkey_map: PubkeyMap,
        pubkey_index: SharedPubkeyIndexRegistry,
        config: OrchestratorConfig,
        selection_proofs: Arc<SelectionProofCache>,
        metrics: RvcMetrics,
    ) -> Self {
        Self {
            signer,
            beacon,
            duty_tracker,
            validator_store,
            pubkey_map,
            pubkey_index,
            config,
            prefetched_periods: RwLock::new(HashSet::new()),
            selection_proofs,
            accepted_subscriptions: parking_lot::Mutex::default(),
            metrics,
        }
    }

    /// Drops the selection proofs below `slot` (see
    /// [`SelectionProofCache::evict_before`]) and the accepted subscriptions
    /// of each epoch (self-check S5). The runner calls this at the start of
    /// each epoch.
    pub(crate) fn evict_selection_proofs_before(&self, slot: Slot) {
        self.selection_proofs.evict_before(slot);
        self.accepted_subscriptions.lock().clear();
    }

    #[tracing::instrument(name = "orchestrator.fetch_epoch_duties", level = "debug", skip_all, fields(epoch = epoch))]
    pub(crate) async fn fetch_epoch_duties(&self, epoch: u64) {
        // Evict old caches to prevent unbounded growth
        self.duty_tracker.evict_old_caches(epoch).await;

        // Attester duties
        if !self.duty_tracker.is_epoch_cached(epoch).await {
            debug!(epoch, "Fetching attester duties for epoch");
            match utils::timed(
                "attester_duty_fetch",
                self.config.timeouts.duty_fetch,
                self.duty_tracker.fetch_duties_for_epoch(epoch),
            )
            .await
            {
                TimedOutcome::Ok(_) => {}
                TimedOutcome::Err(e) => warn!(epoch, error = %e, "Failed to fetch attester duties"),
                TimedOutcome::Timeout => warn!(
                    epoch,
                    "Attester duty fetch timed out after {}s",
                    self.config.timeouts.duty_fetch.as_secs()
                ),
            }
        }

        // Proposer duties
        if !self.duty_tracker.is_proposer_epoch_cached(epoch).await {
            debug!(epoch, "Fetching proposer duties for epoch");
            match utils::timed(
                "proposer_duty_fetch",
                self.config.timeouts.duty_fetch,
                self.duty_tracker.fetch_proposer_duties(epoch),
            )
            .await
            {
                TimedOutcome::Ok(_) => {}
                TimedOutcome::Err(e) => warn!(epoch, error = %e, "Failed to fetch proposer duties"),
                TimedOutcome::Timeout => warn!(
                    epoch,
                    "Proposer duty fetch timed out after {}s",
                    self.config.timeouts.duty_fetch.as_secs()
                ),
            }
        }

        // PTC duties — Gloas+ only. Pre-Gloas BNs reject duties/ptc (often HTTP
        // 500); skipping avoids retry-exhaustion ERROR spam. The coordinator
        // already fetches `current_epoch + 1`, so the first Gloas epoch is
        // prefetched during the last pre-Gloas epoch.
        let ptc_active = ForkName::from_epoch(epoch, &self.config.fork_schedule) >= ForkName::Gloas;
        if ptc_active && !self.duty_tracker.is_ptc_epoch_cached(epoch).await {
            debug!(epoch, "Fetching PTC duties for epoch");
            match utils::timed(
                "ptc_duty_fetch",
                self.config.timeouts.duty_fetch,
                self.duty_tracker.fetch_ptc_duties_for_epoch(epoch),
            )
            .await
            {
                TimedOutcome::Ok(_) => {}
                TimedOutcome::Err(DutyTrackerError::BeaconError(
                    BeaconError::PtcDutiesBeforeFork,
                )) => debug!(epoch, "No PTC duties before the fork"),
                TimedOutcome::Err(e) => warn!(epoch, error = %e, "Failed to fetch PTC duties"),
                TimedOutcome::Timeout => warn!(
                    epoch,
                    "PTC duty fetch timed out after {}s",
                    self.config.timeouts.duty_fetch.as_secs()
                ),
            }
        }

        // Sync committee duties (at period boundaries)
        if !self.duty_tracker.is_sync_period_cached(epoch).await {
            debug!(epoch, "Fetching sync committee duties");
            match utils::timed(
                "sync_duty_fetch",
                self.config.timeouts.duty_fetch,
                self.duty_tracker.fetch_sync_committee_duties(epoch),
            )
            .await
            {
                TimedOutcome::Ok(_) => {}
                TimedOutcome::Err(e) => {
                    warn!(epoch, error = %e, "Failed to fetch sync committee duties")
                }
                TimedOutcome::Timeout => warn!(
                    epoch,
                    "Sync committee duty fetch timed out after {}s",
                    self.config.timeouts.duty_fetch.as_secs()
                ),
            }
        }

        let (attester_count, proposer_count, sync_count, ptc_count) =
            self.duty_tracker.cached_duty_counts(epoch).await;
        debug!(
            epoch,
            attester_count, proposer_count, sync_count, ptc_count, "Duty counts for epoch"
        );

        // Prefetch next-period sync committee duties when approaching period boundary.
        self.maybe_prefetch_next_sync_period(epoch).await;
    }

    /// Proposer-duties-only fetch under a caller-supplied deadline.
    ///
    /// Used on the pre-proposal path when the epoch cache is cold. Does not
    /// fetch attester or sync duties — those stay in the post-duty window.
    pub(crate) async fn fetch_proposer_duties_only(
        &self,
        epoch: u64,
        deadline: Duration,
    ) -> TimedOutcome<Vec<beacon::ProposerDuty>, DutyTrackerError> {
        utils::timed(
            "cold_proposer_duty_fetch",
            deadline,
            self.duty_tracker.fetch_proposer_duties(epoch),
        )
        .await
    }

    /// Prefetches the sync-committee duties of the next period in the last
    /// `PREFETCH_LOOKAHEAD` epochs of the current period (epochs 252 to 255
    /// of a period).
    ///
    /// The duties feed the next-period sync-committee subscriptions that the
    /// epoch-boundary runner sends in these epochs. This is a warm-up only:
    /// the runner's DutyFetch step fetches a period that is not cached.
    ///
    /// A `HashSet<Period>` guard keeps the fetch to one per period, also when
    /// the function runs more than one time in the window. The period goes
    /// into the guard only after a fetch that succeeds, so a failed fetch is
    /// tried again.
    async fn maybe_prefetch_next_sync_period(&self, current_epoch: u64) {
        let pos = current_epoch % EPOCHS_PER_SYNC_COMMITTEE_PERIOD;
        if pos < EPOCHS_PER_SYNC_COMMITTEE_PERIOD - PREFETCH_LOOKAHEAD {
            return;
        }

        let next_period = current_epoch / EPOCHS_PER_SYNC_COMMITTEE_PERIOD + 1;
        let next_period_first_epoch = next_period * EPOCHS_PER_SYNC_COMMITTEE_PERIOD;

        // Idempotency: skip if this period has already been successfully prefetched.
        // INVARIANT: this function is called from a single sequential task (the slot loop),
        // so the read → write gap below is not a TOCTOU race in practice.
        {
            let guard = self.prefetched_periods.read().await;
            if guard.contains(&next_period) {
                debug!(
                    current_epoch,
                    next_period, "Sync committee prefetch already done for period"
                );
                return;
            }
        }

        debug!(
            current_epoch,
            next_period, next_period_first_epoch, "Prefetching next-period sync committee duties"
        );

        match utils::timed(
            "sync_duty_prefetch",
            self.config.timeouts.duty_fetch,
            self.duty_tracker.fetch_sync_committee_duties(next_period_first_epoch),
        )
        .await
        {
            TimedOutcome::Ok(_) => {
                info!(
                    next_period,
                    next_period_first_epoch, "Prefetched sync committee duties for next period"
                );
                // Mark as done immediately after a successful fetch so that the next call
                // in the lookahead window skips the BN round-trip.
                self.prefetched_periods.write().await.insert(next_period);
            }
            TimedOutcome::Err(e) => {
                warn!(
                    next_period,
                    next_period_first_epoch,
                    error = %e,
                    "Failed to prefetch sync committee duties for next period"
                );
            }
            TimedOutcome::Timeout => {
                warn!(
                    next_period,
                    next_period_first_epoch,
                    "Sync committee duty prefetch timed out after {}s",
                    self.config.timeouts.duty_fetch.as_secs()
                );
            }
        }
    }

    /// Sets `proposer_root_changed` when a previously cached proposer
    /// `dependent_root` changes, with no await after the refresh, so a caller
    /// that drops the check part way still sees a change it cached.
    ///
    /// The new root is the one the refresh cached, not a later cache read. A
    /// revocation after the cache sample makes the refresh refill the epoch;
    /// a refill with the sampled root is not a root change and is not counted
    /// as a reorg.
    #[tracing::instrument(name = "orchestrator.check_reorg", level = "debug", skip_all, fields(epoch = current_epoch))]
    pub(crate) async fn check_reorg_at_epoch_boundary(
        &self,
        current_epoch: u64,
        proposer_root_changed: &AtomicBool,
    ) {
        for epoch in [current_epoch, current_epoch + 1] {
            let attester_cached = self.duty_tracker.is_epoch_cached(epoch).await;
            let old_attester_root = self.duty_tracker.get_cached_dependent_root(epoch).await;
            match utils::timed(
                "attester_reorg_check",
                self.config.timeouts.duty_fetch,
                self.duty_tracker.check_and_refetch_if_root_changed(epoch),
            )
            .await
            {
                TimedOutcome::Ok(true) if attester_cached => {
                    let new_root = self.duty_tracker.get_cached_dependent_root(epoch).await;
                    warn!(
                        epoch,
                        old_head = ?old_attester_root,
                        new_head = ?new_root,
                        "Reorg detected: attester duties refetched"
                    );
                    self.metrics.duty_reorg_detected.with_label_values(&["attester"]).inc();
                }
                TimedOutcome::Ok(true) => {
                    debug!(epoch, "Attester duties fetched (was uncached)");
                }
                TimedOutcome::Ok(false) => {}
                TimedOutcome::Err(e) => {
                    warn!(epoch, error = %e, "Failed to check attester dependent root");
                }
                TimedOutcome::Timeout => {
                    warn!(
                        epoch,
                        "Attester reorg check timed out after {}s",
                        self.config.timeouts.duty_fetch.as_secs()
                    );
                }
            }

            let old_proposer_root =
                self.duty_tracker.get_cached_proposer_dependent_root(epoch).await;
            #[cfg(test)]
            reach_proposer_reorg_point(epoch, ProposerReorgPoint::AfterSample);
            let refreshed = utils::timed(
                "proposer_reorg_check",
                self.config.timeouts.duty_fetch,
                self.duty_tracker.check_and_refetch_proposer_if_root_changed(epoch),
            )
            .await;
            #[cfg(test)]
            reach_proposer_reorg_point(epoch, ProposerReorgPoint::AfterRefresh);
            match refreshed {
                TimedOutcome::Ok(Some(new_root))
                    if old_proposer_root.as_ref() == Some(&new_root) =>
                {
                    debug!(epoch, head = %new_root, "Proposer duties refilled with the sampled root");
                }
                TimedOutcome::Ok(Some(new_root)) if old_proposer_root.is_some() => {
                    proposer_root_changed.store(true, Ordering::Release);
                    warn!(
                        epoch,
                        old_head = ?old_proposer_root,
                        new_head = %new_root,
                        "Reorg detected: proposer duties refetched"
                    );
                    self.metrics.duty_reorg_detected.with_label_values(&["proposer"]).inc();
                }
                TimedOutcome::Ok(Some(_)) => {
                    debug!(epoch, "Proposer duties fetched (was uncached)");
                }
                TimedOutcome::Ok(None) => {}
                TimedOutcome::Err(e) => {
                    warn!(epoch, error = %e, "Failed to check proposer dependent root");
                }
                TimedOutcome::Timeout => {
                    warn!(
                        epoch,
                        "Proposer reorg check timed out after {}s",
                        self.config.timeouts.duty_fetch.as_secs()
                    );
                }
            }

            // Same Gloas gate as fetch_epoch_duties: uncached pre-Gloas would
            // otherwise POST duties/ptc and surface BN 500s as ERROR.
            if ForkName::from_epoch(epoch, &self.config.fork_schedule) >= ForkName::Gloas {
                let old_ptc_root = self.duty_tracker.get_cached_ptc_dependent_root(epoch).await;
                #[cfg(test)]
                BEFORE_PTC_REFRESH.with(|hook| {
                    if let Some(hook) = hook.borrow_mut().as_mut() {
                        hook();
                    }
                });
                match utils::timed(
                    "ptc_reorg_check",
                    self.config.timeouts.duty_fetch,
                    self.duty_tracker.check_and_refetch_ptc_if_root_changed(epoch),
                )
                .await
                {
                    // A revocation after the old-root read also gives Ok(true):
                    // only a change of root is a reorg.
                    TimedOutcome::Ok(true) if old_ptc_root.is_some() => {
                        let new_root = self.duty_tracker.get_cached_ptc_dependent_root(epoch).await;
                        if new_root == old_ptc_root {
                            debug!(epoch, head = ?new_root, "PTC duties refilled with the sampled root");
                        } else {
                            warn!(
                                epoch,
                                old_head = ?old_ptc_root,
                                new_head = ?new_root,
                                "Reorg detected: PTC duties refetched"
                            );
                            self.metrics.duty_reorg_detected.with_label_values(&["ptc"]).inc();
                        }
                    }
                    TimedOutcome::Ok(true) => {
                        debug!(epoch, "PTC duties fetched (was uncached)");
                    }
                    TimedOutcome::Ok(false) => {}
                    TimedOutcome::Err(DutyTrackerError::BeaconError(
                        BeaconError::PtcDutiesBeforeFork,
                    )) => debug!(epoch, "No PTC duties before the fork"),
                    TimedOutcome::Err(e) => {
                        warn!(epoch, error = %e, "Failed to check PTC dependent root");
                    }
                    TimedOutcome::Timeout => {
                        warn!(
                            epoch,
                            "PTC reorg check timed out after {}s",
                            self.config.timeouts.duty_fetch.as_secs()
                        );
                    }
                }
            }
        }
    }

    /// POSTs `prepare_beacon_proposer` for the local keys whose validator
    /// index is known.
    ///
    /// Gloas does not stop this call: the beacon node takes the fee recipient
    /// of a local payload from it (#1053).
    ///
    /// [`PrepareOutcome::Complete`] with no local key, or after a POST that
    /// covered every local key. `Partial`
    /// after a POST of the keys with an index while others have none yet,
    /// and `NoIndices`, with no POST, while no key has one. A failed POST is
    /// [`OrchestratorError::Beacon`], and one cut by `timeouts.preparation`
    /// is [`OrchestratorError::OperationTimedOut`].
    ///
    /// The registry token is captured under the read lock the indices are
    /// read under. [`PrepareOutcome::Stale`], with no POST, while the
    /// registry is stale or once the token moved before the POST, and
    /// `Stale` after a POST during which it moved: that POST may carry an
    /// index from before a revocation.
    #[tracing::instrument(name = "orchestrator.prepare_proposers", level = "debug", skip_all, fields(epoch = epoch))]
    pub(crate) async fn prepare_proposers(
        &self,
        epoch: u64,
    ) -> Result<PrepareOutcome, OrchestratorError> {
        // O(validators): one registry lookup per local key — no duty-cache scan.
        // Build the preparations list under short sync locks (no await held).
        let (token, preparations, unresolved) = {
            #[cfg(test)]
            reach_prepare_point(PreparePoint::BeforeSnapshot);
            let pubkey_snapshot = self.pubkey_map.read().clone();
            let index_registry = self.pubkey_index.read();
            let token = index_registry.freshness();
            if token == RegistryFreshness::Stale {
                drop(index_registry);
                return Ok(deferred_preparation(epoch));
            }
            let mut out = Vec::with_capacity(pubkey_snapshot.len());
            let mut unresolved = 0;
            for (pubkey_bytes, pubkey) in &pubkey_snapshot {
                let fee_recipient =
                    self.validator_store.effective_fee_recipient(&pubkey.to_bytes());
                let fee_recipient_hex = format!("0x{}", hex::encode(fee_recipient));

                match index_registry.index_of(pubkey_bytes) {
                    Some(validator_index) => {
                        out.push(ProposerPreparation {
                            validator_index: validator_index.to_string(),
                            fee_recipient: fee_recipient_hex,
                        });
                    }
                    None => {
                        unresolved += 1;
                        debug!(
                            pubkey = %format!("0x{}", hex::encode(pubkey_bytes)),
                            "No validator index found for proposer preparation"
                        );
                    }
                }
            }
            drop(index_registry);
            #[cfg(test)]
            reach_prepare_point(PreparePoint::AfterSnapshot);
            (token, out, unresolved)
        };

        if preparations.is_empty() {
            return Ok(if unresolved == 0 {
                PrepareOutcome::Complete
            } else {
                PrepareOutcome::NoIndices
            });
        }

        if self.index_freshness() != token {
            return Ok(deferred_preparation(epoch));
        }
        let count = preparations.len();
        match utils::timed(
            PROPOSER_PREPARATION,
            self.config.timeouts.preparation,
            self.beacon.prepare_beacon_proposer(&preparations),
        )
        .await
        {
            TimedOutcome::Ok(()) => {
                if self.index_freshness() != token {
                    info!(
                        epoch,
                        count,
                        "Proposer preparations sent while a beacon-node revocation moved the validator indices; sending again once they are re-checked"
                    );
                    return Ok(PrepareOutcome::Stale);
                }
                #[cfg(test)]
                reach_prepare_point(PreparePoint::AfterPostCheck);
                info!(count, "Sent proposer preparations");
                Ok(if unresolved == 0 {
                    PrepareOutcome::Complete
                } else {
                    PrepareOutcome::Partial { unresolved }
                })
            }
            TimedOutcome::Err(e) => {
                warn!(error = %e, "Failed to send proposer preparations");
                Err(OrchestratorError::Beacon(e))
            }
            TimedOutcome::Timeout => {
                warn!(
                    "Proposer preparation timed out after {}s",
                    self.config.timeouts.preparation.as_secs()
                );
                Err(OrchestratorError::OperationTimedOut { operation: PROPOSER_PREPARATION })
            }
        }
    }

    /// The registry token [`Self::prepare_proposers`] captures. The read
    /// lock is held only for this call.
    pub(crate) fn index_freshness(&self) -> RegistryFreshness {
        self.pubkey_index.read().freshness()
    }

    /// The local keys whose validator index is known: the size of the POST
    /// a [`Self::prepare_proposers`] call would make now.
    pub(crate) fn resolved_proposer_count(&self) -> usize {
        let pubkeys: Vec<[u8; 48]> = self.pubkey_map.read().keys().copied().collect();
        let index_registry = self.pubkey_index.read();
        pubkeys.iter().filter(|pubkey| index_registry.index_of(pubkey).is_some()).count()
    }

    /// The revocation watch of the beacon node. The runner reads it before
    /// its first duty-cache check (self-check S1).
    pub(crate) fn revocation_watch(&self) -> beacon::DutyFence {
        self.beacon.revocation_watch()
    }

    /// [`Self::submit_committee_subscriptions_under`] with a watch that the
    /// call reads first.
    pub(crate) async fn submit_committee_subscriptions(
        &self,
        epoch: u64,
    ) -> Result<(), OrchestratorError> {
        self.submit_committee_subscriptions_under(epoch, &self.beacon.revocation_watch()).await
    }

    /// Gets a selection proof for each local attester duty of `epoch` from
    /// the shared cache, and POSTs the epoch's committee subscriptions.
    ///
    /// Up to `min(32, dispatch_limits.concurrency)` duties get their proofs
    /// at the same time. Each duty checks the store gate, then the admission
    /// fence, and then gets its proof from the cache, so the concurrency does
    /// not change which duties can sign.
    ///
    /// `duties_watch` is the revocation watch of the beacon node. The caller
    /// reads it before the duty reads, and each duty checks that watch with
    /// its own fence. The runner reads it before its first duty-cache check
    /// (self-check S1). After a revocation, no later duty signs, because its
    /// duty can come from the revoked node. The duty cache applies the same
    /// rule to each read. Each
    /// POST checks the watch again when it starts, and the beacon node checks
    /// it again before each HTTP attempt (Harper B2). After a move, the call
    /// sends no POST and returns `Beacon(RevokedInFlight)`. Then the runner
    /// step tries again with current duties.
    ///
    /// A duty whose proof is in the cache, or in flight for aggregation, does
    /// not sign again. The cache signs only for the owner of the key, and the
    /// owner checks the store gate again before the signer call. The signer
    /// checks the store gate and the admission of the fence just before the
    /// backend call, and again after the backend returns (PR #1046, RSA B1).
    /// A proof from a sign that is in flight at a store disable or at a
    /// revocation goes into no cache entry and no POST.
    ///
    /// A duty can wait in the cache for the proof of another owner, for
    /// example an aggregation duty. After the wait, the duty does not check
    /// its fence again (#1040). The watch check of each POST covers the wait.
    /// The per-duty fence and `duties_watch` must read the same revocation
    /// generation, as in `BnManager`. The caller reads the watch before each
    /// fence, and the generation only goes up. Thus a revocation during the
    /// wait also moves the watch, and no POST carries the duty from before
    /// the revocation.
    ///
    /// The subscriptions go in POSTs with a maximum of 512 subscriptions in
    /// each POST. A maximum of `SUBSCRIPTION_CHUNKS_IN_FLIGHT` (4) POSTs are
    /// in flight at the same time (RSA B4). Each POST has its own
    /// `timeouts.preparation` bound, from its start. A failed POST does not
    /// stop the other POSTs.
    ///
    /// The service keeps the subscriptions of each accepted POST, with the
    /// watch of the pass. A retry of a pass that did not complete sends only
    /// the other subscriptions (self-check S5). A pass that returns `Ok`, a
    /// move of the generation, and the eviction at the start of a runner
    /// epoch clear them.
    ///
    /// `Ok` when the epoch needs no further send: each POST went out, or there
    /// is nothing to send (no own duty, or the store gate closed for each
    /// one). After a move of the watch, the result is
    /// `Beacon(RevokedInFlight)`, also when there is nothing to send. Then the
    /// runner step stays pending (Harper B1). A selection proof that fails to sign
    /// is a warn, and skips its duty. A slot below the cache's eviction cutoff
    /// skips its duty too, unless a live owner admitted before the eviction
    /// delivers its proof: the cutoff stops only a new owner. A failed POST is
    /// [`OrchestratorError::Beacon`], and one cut by `timeouts.preparation`
    /// is [`OrchestratorError::OperationTimedOut`]. After more than one failed
    /// POST, the result is the first failure in chunk order.
    #[tracing::instrument(name = "orchestrator.submit_committee_subscriptions", level = "debug", skip_all, fields(epoch = epoch))]
    pub(crate) async fn submit_committee_subscriptions_under(
        &self,
        epoch: u64,
        duties_watch: &beacon::DutyFence,
    ) -> Result<(), OrchestratorError> {
        let mut own_duties = Vec::new();
        let pubkey_snapshot = self.pubkey_map.read().clone();

        for slot_offset in 0..SLOTS_PER_EPOCH {
            let slot = epoch * SLOTS_PER_EPOCH + slot_offset;
            let duties = self.duty_tracker.get_duties_for_slot(slot).await;
            #[cfg(test)]
            AFTER_SLOT_DUTIES.with(|hook| {
                if let Some(hook) = hook.borrow_mut().as_mut() {
                    hook(slot);
                }
            });

            for duty in duties {
                // Only subscribe for our own validators (O(1) by compressed bytes).
                let Some(duty_bytes) = parse_pubkey_bytes(&duty.pubkey) else {
                    warn!(
                        slot,
                        validator_index = duty.validator_index,
                        "Skipping committee subscription: the duty has an invalid public key"
                    );
                    continue;
                };
                let Some(pubkey) = pubkey_snapshot.get(&duty_bytes).cloned() else {
                    continue;
                };
                own_duties.push((slot, duty_bytes, pubkey, duty));
            }
        }

        let signs = SUBSCRIPTION_SIGNS.min(self.config.dispatch_limits.concurrency as usize);
        let mut subscriptions: Vec<BeaconCommitteeSubscription> = stream::iter(own_duties)
            .map(|(slot, duty_bytes, pubkey, duty)| async move {
                // Same store gate as aggregate production: doppelganger-off
                // signing allows every pubkey, so `enabled = false` must skip
                // before `sign_selection_proof`.
                let pk_bytes = pubkey.to_bytes();
                if !self.validator_store.is_signing_enabled(&pk_bytes) {
                    warn!(
                        pubkey = %TruncatedPubkey::new(&duty.pubkey),
                        slot,
                        "Skipping committee subscription: validator signing is disabled"
                    );
                    return None;
                }

                let committee_length = duty.committee_length;
                let wire = &duty.raw;

                let fence = match self.beacon.duty_fence() {
                    Ok(fence)
                        if !super::slot_context::admission_blocks(
                            signer::SigningDuty::SelectionProof,
                            &[&fence, duties_watch],
                        ) =>
                    {
                        fence
                    }
                    _ => {
                        warn!(
                            slot,
                            "skipping committee subscription: beacon node admission revoked"
                        );
                        return None;
                    }
                };
                let lookup = self.selection_proofs.get_or_sign((slot, duty_bytes), || async {
                    if !self.validator_store.is_signing_enabled(&pk_bytes) {
                        return Err(SubscriptionProofSkip::Disabled);
                    }
                    super::slot_context::under_admission(
                        &fence,
                        self.signer.sign_selection_proof(
                            slot,
                            &pubkey,
                            &self.config.fork_schedule,
                            &self.config.genesis_validators_root,
                        ),
                    )
                    .await
                    .map_err(SubscriptionProofSkip::Failed)
                });
                let selection_proof = match lookup.await {
                    Ok(sig) => sig,
                    Err(SelectionProofError::Evicted { slot }) => {
                        debug!(
                            slot,
                            "subscription selection proof slot is below the eviction cutoff"
                        );
                        return None;
                    }
                    Err(SelectionProofError::Sign(SubscriptionProofSkip::Disabled)) => {
                        warn!(
                            pubkey = %TruncatedPubkey::new(&duty.pubkey),
                            slot,
                            "Skipping committee subscription: validator signing is disabled"
                        );
                        return None;
                    }
                    Err(SelectionProofError::Sign(SubscriptionProofSkip::Failed(e))) => {
                        warn!(
                            validator_index = %duty.validator_index,
                            slot,
                            error = %e,
                            "Failed to sign selection proof for subscription"
                        );
                        return None;
                    }
                };

                let is_agg = is_aggregator(committee_length, &selection_proof.to_bytes());

                Some(BeaconCommitteeSubscription {
                    validator_index: wire.validator_index.clone(),
                    committee_index: wire.committee_index.clone(),
                    committees_at_slot: wire.committees_at_slot.clone(),
                    slot: wire.slot.clone(),
                    is_aggregator: is_agg,
                })
            })
            .buffer_unordered(signs)
            .filter_map(std::future::ready)
            .collect()
            .await;
        // Self-check S5: a retry sends only the subscriptions that no beacon
        // node accepted in an earlier pass of the same generation.
        self.with_accepted(epoch, duties_watch, |accepted| {
            subscriptions
                .retain(|subscription| !accepted.contains(&subscription_key(subscription)));
        });

        if subscriptions.is_empty() && !duties_watch.holds() {
            // A move after the duty read can skip each duty. Then the pass
            // has nothing to send, but the epoch is not complete: the runner
            // step must stay pending and read the duties again (Harper B1).
            return Err(revoked_after_the_duty_read(epoch, 0));
        }

        // Each chunk checks the watch when it starts. The first failed chunk
        // in the sequence of the chunks gives the result. The stream items
        // are chunk numbers: a `Chunks` iterator across an await is not `Send`.
        let chunks = subscriptions.len().div_ceil(SUBSCRIPTION_CHUNK);
        let subscriptions = &subscriptions;
        let mut sent: Vec<(usize, Result<(), OrchestratorError>)> = stream::iter(0..chunks)
            .map(|index| async move {
                let chunk = subscriptions.chunks(SUBSCRIPTION_CHUNK).nth(index).unwrap_or_default();
                (index, self.post_subscriptions(epoch, duties_watch, chunk).await)
            })
            .buffer_unordered(SUBSCRIPTION_CHUNKS_IN_FLIGHT)
            .collect()
            .await;
        sent.sort_unstable_by_key(|(index, _)| *index);
        let sent = sent.into_iter().map(|(_, outcome)| outcome).fold(Ok(()), Result::and);
        if sent.is_ok() {
            // The epoch needs no retry. A later call sends each subscription.
            self.accepted_subscriptions.lock().remove(&epoch);
        }
        sent
    }

    /// One committee-subscription POST, under `timeouts.preparation`. No POST
    /// goes out after `duties_watch` moves, because the duties can come from
    /// a node that lost its admission.
    async fn post_subscriptions(
        &self,
        epoch: u64,
        duties_watch: &beacon::DutyFence,
        subscriptions: &[BeaconCommitteeSubscription],
    ) -> Result<(), OrchestratorError> {
        let count = subscriptions.len();
        if !duties_watch.holds() {
            return Err(revoked_after_the_duty_read(epoch, count));
        }
        match utils::timed(
            COMMITTEE_SUBSCRIPTION,
            self.config.timeouts.preparation,
            self.beacon.submit_beacon_committee_subscriptions_fenced(subscriptions, duties_watch),
        )
        .await
        {
            TimedOutcome::Ok(()) => {
                info!(count, epoch, "Sent committee subscriptions");
                self.with_accepted(epoch, duties_watch, |accepted| {
                    accepted.extend(subscriptions.iter().map(subscription_key));
                });
                Ok(())
            }
            TimedOutcome::Err(e) => {
                warn!(epoch, error = %e, "Failed to send committee subscriptions");
                Err(OrchestratorError::Beacon(e))
            }
            TimedOutcome::Timeout => {
                warn!(
                    epoch,
                    "Committee subscription timed out after {}s",
                    self.config.timeouts.preparation.as_secs()
                );
                Err(OrchestratorError::OperationTimedOut { operation: COMMITTEE_SUBSCRIPTION })
            }
        }
    }

    /// Runs `apply` on the accepted subscriptions of `epoch` (self-check S5).
    /// First it drops each entry from before a move of the generation: after
    /// a revocation, a retry sends each subscription again.
    fn with_accepted(
        &self,
        epoch: u64,
        duties_watch: &beacon::DutyFence,
        apply: impl FnOnce(&mut HashSet<SubscriptionKey>),
    ) {
        let mut accepted = self.accepted_subscriptions.lock();
        accepted.retain(|_, (watch, _)| watch.holds());
        let entry = accepted.entry(epoch).or_insert_with(|| (duties_watch.clone(), HashSet::new()));
        apply(&mut entry.1);
    }

    /// Sends the sync-committee subscriptions of the runner's
    /// SyncCommitteeSubscriptions step to the beacon nodes in one POST.
    pub(crate) async fn submit_sync_committee_subscriptions(
        &self,
        subscriptions: &[SyncCommitteeSubscription],
    ) -> Result<(), beacon::BeaconError> {
        self.beacon.submit_sync_committee_subscriptions(subscriptions).await
    }

    /// Count attester/proposer/sync duties for the epoch and emit the
    /// `Epoch boundary summary` info line.
    ///
    /// Iterates the slot range once (attester + proposer per slot) rather than
    /// two separate 32-slot loops.
    pub(crate) async fn log_epoch_boundary_summary(&self, current_epoch: u64) {
        let (attester_count, proposer_count, sync_count) =
            self.epoch_boundary_summary_counts(current_epoch).await;
        info!(
            epoch = current_epoch,
            attester_count, proposer_count, sync_count, "Epoch boundary summary"
        );
    }

    /// Counts used by the epoch-boundary summary.
    ///
    /// Single pass over `[epoch * 32, epoch * 32 + 32)` for attester and
    /// proposer duties. The sync-committee duties are those of the period of
    /// `epoch`, also at the last slot of a period, where a message signs
    /// with the committee of the next period.
    pub(crate) async fn epoch_boundary_summary_counts(&self, epoch: u64) -> (usize, usize, usize) {
        let mut attester_count = 0usize;
        let mut proposer_count = 0usize;
        for slot_offset in 0..SLOTS_PER_EPOCH {
            let slot = epoch * SLOTS_PER_EPOCH + slot_offset;
            attester_count += self.duty_tracker.get_duties_for_slot(slot).await.len();
            if self.duty_tracker.get_proposer_duty(slot).await.is_some() {
                proposer_count += 1;
            }
        }
        let period = DutyTracker::sync_committee_period(epoch);
        let sync_duties = self.duty_tracker.get_sync_committee_duties_for_period(period).await;
        let sync_count = sync_duties.map_or(0, |duties| duties.len());
        (attester_count, proposer_count, sync_count)
    }
}

/// This enum defines the points in [`DutyManagementService::prepare_proposers`]
/// where a test can change the index registry.
#[cfg(test)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum PreparePoint {
    /// The hook runs before the read lock captures the token and the indices.
    BeforeSnapshot,
    /// The hook runs after the read lock ends and before the token check that
    /// precedes the POST.
    AfterSnapshot,
    /// The hook runs after the token check that follows a successful POST.
    AfterPostCheck,
}

#[cfg(test)]
type PrepareHook = Box<dyn FnMut(PreparePoint)>;

#[cfg(test)]
type SlotDutiesHook = Box<dyn FnMut(Slot)>;

/// A point in [`DutyManagementService::check_reorg_at_epoch_boundary`] where
/// a test can move the admission generation.
#[cfg(test)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProposerReorgPoint {
    /// After the proposer cache sample of an epoch, before its refresh.
    AfterSample,
    /// After the refresh of that epoch returns, before its result is used.
    AfterRefresh,
}

#[cfg(test)]
type ProposerReorgHook = Box<dyn FnMut(u64, ProposerReorgPoint)>;

#[cfg(test)]
thread_local! {
    /// Runs in [`DutyManagementService::submit_committee_subscriptions`] after
    /// the read of the duties of each slot, when a test sets it on this thread.
    static AFTER_SLOT_DUTIES: std::cell::RefCell<Option<SlotDutiesHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// Runs at each [`ProposerReorgPoint`] of each epoch, when a test sets it
    /// on this thread.
    static PROPOSER_REORG_HOOK: std::cell::RefCell<Option<ProposerReorgHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn reach_proposer_reorg_point(epoch: u64, point: ProposerReorgPoint) {
    PROPOSER_REORG_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().as_mut() {
            hook(epoch, point);
        }
    });
}

#[cfg(test)]
thread_local! {
    /// Runs in [`DutyManagementService::check_reorg_at_epoch_boundary`] after
    /// the read of the old PTC root, before the PTC refresh, when a test sets
    /// it on this thread.
    static BEFORE_PTC_REFRESH: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    static PREPARE_HOOK: std::cell::RefCell<Option<PrepareHook>> =
        const { std::cell::RefCell::new(None) };
}

/// This function runs the hook that [`arm_prepare_hook`] sets on this thread,
/// if a hook is set.
#[cfg(test)]
fn reach_prepare_point(point: PreparePoint) {
    PREPARE_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().as_mut() {
            hook(point);
        }
    });
}

/// This function runs `hook` at each [`PreparePoint`] on this thread until the
/// guard drops.
#[cfg(test)]
pub(crate) fn arm_prepare_hook(hook: impl FnMut(PreparePoint) + 'static) -> PrepareHookGuard {
    PREPARE_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    PrepareHookGuard
}

/// The guard removes the prepare hook when it drops, including after a failed
/// assertion.
#[cfg(test)]
pub(crate) struct PrepareHookGuard;

#[cfg(test)]
impl Drop for PrepareHookGuard {
    fn drop(&mut self) {
        PREPARE_HOOK.with(|slot| *slot.borrow_mut() = None);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use beacon::{BeaconClient, BeaconClientConfig};
    use crypto::{CompositeSigner, KeyManager, LocalSigner};
    use duty_tracker::DutyTracker;
    use eth_types::ForkSchedule;
    use signer::{always_enabled, SignerService};
    use slashing::SlashingDb;

    use validator_store::ValidatorStore;

    use super::*;
    use crate::orchestrator::coordinator::OrchestratorConfig;

    // EPOCHS_PER_SYNC_COMMITTEE_PERIOD = 256.
    // Period 0 spans epochs 0..=255; period 1 spans epochs 256..=511.
    // Lookahead window within period 0: epochs 252 to 255.
    const PERIOD: u64 = EPOCHS_PER_SYNC_COMMITTEE_PERIOD;

    fn make_fork_schedule() -> Arc<ForkSchedule> {
        Arc::new(ForkSchedule {
            genesis_fork_version: [0, 0, 0, 1],
            altair_fork_epoch: 0,
            altair_fork_version: [0, 0, 0, 2],
            bellatrix_fork_epoch: 0,
            bellatrix_fork_version: [0, 0, 0, 3],
            capella_fork_epoch: 0,
            capella_fork_version: [0, 0, 0, 4],
            deneb_fork_epoch: 0,
            deneb_fork_version: [0, 0, 0, 5],
            electra_fork_epoch: 0,
            electra_fork_version: [0, 0, 0, 6],
            fulu_fork_epoch: u64::MAX,
            fulu_fork_version: [0, 0, 0, 7],
            gloas_fork_epoch: u64::MAX,
            gloas_fork_version: [0, 0, 0, 8],
        })
    }

    fn make_config() -> OrchestratorConfig {
        OrchestratorConfig::new([0xaa; 32], make_fork_schedule())
    }

    fn sync_duties_response() -> serde_json::Value {
        serde_json::json!({
            "execution_optimistic": false,
            "data": [{
                "pubkey": "0x000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
                "validator_index": 1,
                "validator_sync_committee_indices": ["0"]
            }]
        })
    }

    async fn build_service_no_validators(beacon_url: &str) -> DutyManagementService {
        let beacon_config = BeaconClientConfig::new(beacon_url)
            .with_timeout(Duration::from_secs(5))
            .with_max_retries(1);
        let beacon =
            Arc::new(BeaconClient::for_test(beacon_config).unwrap()) as Arc<dyn BeaconNodeClient>;
        // Upcast: wide object only.
        let duty_tracker = Arc::new(DutyTracker::for_test(beacon.clone(), vec![]));
        let composite = Arc::new(CompositeSigner::new(LocalSigner::new(KeyManager::new())));
        let slashing_db = Arc::new(SlashingDb::open_in_memory().unwrap());
        let signer = Arc::new(
            SignerService::for_test(composite, slashing_db).with_enablement(always_enabled()),
        );
        let pubkey_map = Arc::new(parking_lot::RwLock::new(HashMap::new()));
        let validator_store = Arc::new(ValidatorStore::new([0xffu8; 20], 30_000_000));
        DutyManagementService::new(
            signer,
            beacon,
            duty_tracker,
            validator_store,
            pubkey_map,
            crate::pubkey_index::PubkeyIndexRegistry::shared(),
            make_config(),
            Arc::default(),
            RvcMetrics::for_test(),
        )
    }

    /// The POSTs that the server got for the duties of the next period.
    async fn next_period_fetches(server: &MockServer) -> usize {
        let route = format!("/eth/v1/validator/duties/sync/{PERIOD}");
        let requests = server.received_requests().await.expect("wiremock records the requests");
        requests.iter().filter(|request| request.url.path() == route).count()
    }

    /// The warm-up at epoch PERIOD - 4, the first epoch of the window,
    /// prefetches the duties of the next period one time.
    #[tokio::test]
    async fn test_prefetch_fires_in_last_4_epochs() {
        let server = MockServer::start().await;
        mount_warm_up_routes(&server, PERIOD - 4).await;

        let service = build_service_no_validators(&server.uri()).await;
        service.fetch_epoch_duties(PERIOD - 4).await;

        assert_eq!(
            next_period_fetches(&server).await,
            1,
            "At epoch PERIOD - 4, the warm-up must prefetch the duties of the next period one time."
        );
    }

    /// Prefetch also fires for epoch PERIOD-1 (pos = 255 = PERIOD - 1).
    #[tokio::test]
    async fn test_prefetch_fires_at_last_epoch_of_period() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/eth/v1/validator/duties/sync/{}", PERIOD)))
            .respond_with(ResponseTemplate::new(200).set_body_json(sync_duties_response()))
            .expect(1)
            .mount(&server)
            .await;

        let service = build_service_no_validators(&server.uri()).await;
        service.maybe_prefetch_next_sync_period(PERIOD - 1).await;
    }

    /// The prefetch does not fire before the window: epoch PERIOD - 5 is the
    /// last epoch before it.
    #[tokio::test]
    async fn test_prefetch_outside_window_does_not_fire() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/eth/v1/validator/duties/sync/{}", PERIOD)))
            .respond_with(ResponseTemplate::new(200).set_body_json(sync_duties_response()))
            .mount(&server)
            .await;

        let service = build_service_no_validators(&server.uri()).await;
        service.maybe_prefetch_next_sync_period(PERIOD - 5).await;

        assert_eq!(
            next_period_fetches(&server).await,
            0,
            "At epoch PERIOD - 5, the prefetch must not request the duties of the next period."
        );
    }

    // ──────────────────────────────────────────────────────────────────────────
    // test_prefetch_retries_on_transient_failure (RED → GREEN)
    // ──────────────────────────────────────────────────────────────────────────

    /// After a transient fetch failure at PERIOD_END-1 the period is NOT marked as
    /// prefetched, so the next call succeeds and duties become available.
    #[tokio::test]
    async fn test_prefetch_retries_on_transient_failure() {
        let server = MockServer::start().await;

        // First call: 500 → failure (up_to_n_times(1) so only the first request fails)
        Mock::given(method("POST"))
            .and(path(format!("/eth/v1/validator/duties/sync/{}", PERIOD)))
            .respond_with(ResponseTemplate::new(500).set_body_string("transient"))
            .up_to_n_times(1)
            .mount(&server)
            .await;

        // Second call: 200 → success
        Mock::given(method("POST"))
            .and(path(format!("/eth/v1/validator/duties/sync/{}", PERIOD)))
            .respond_with(ResponseTemplate::new(200).set_body_json(sync_duties_response()))
            .expect(1)
            .mount(&server)
            .await;

        // max_retries(0) so the beacon client does NOT auto-retry 5xx; this lets us
        // simulate a transient failure at the DutyManagementService level.
        let beacon_config = BeaconClientConfig::new(server.uri())
            .with_timeout(Duration::from_secs(5))
            .with_max_retries(0);
        let beacon_client =
            Arc::new(BeaconClient::for_test(beacon_config).unwrap()) as Arc<dyn BeaconNodeClient>;
        // Upcast: wide object only.
        let duty_tracker =
            Arc::new(DutyTracker::for_test(beacon_client.clone(), vec!["1".to_string()]));
        let composite = Arc::new(CompositeSigner::new(LocalSigner::new(KeyManager::new())));
        let slashing_db = Arc::new(SlashingDb::open_in_memory().unwrap());
        let signer = Arc::new(
            SignerService::for_test(composite, slashing_db).with_enablement(always_enabled()),
        );
        let pubkey_map = Arc::new(parking_lot::RwLock::new(HashMap::new()));
        let validator_store = Arc::new(ValidatorStore::new([0xffu8; 20], 30_000_000));
        let service = DutyManagementService::new(
            signer,
            beacon_client,
            duty_tracker.clone(),
            validator_store,
            pubkey_map,
            crate::pubkey_index::PubkeyIndexRegistry::shared(),
            make_config(),
            Arc::default(),
            RvcMetrics::for_test(),
        );

        // First attempt at PERIOD-1: fails
        service.maybe_prefetch_next_sync_period(PERIOD - 1).await;
        assert!(
            duty_tracker.get_sync_committee_duties(PERIOD * SLOTS_PER_EPOCH).await.is_empty(),
            "duties must be empty after transient failure"
        );

        // Second attempt: must succeed because period is NOT in prefetched_periods
        service.maybe_prefetch_next_sync_period(PERIOD - 1).await;
        assert!(
            !duty_tracker.get_sync_committee_duties(PERIOD * SLOTS_PER_EPOCH).await.is_empty(),
            "duties must be present after successful retry"
        );
    }

    // ──────────────────────────────────────────────────────────────────────────
    // test_prefetch_idempotent (RED → GREEN)
    // ──────────────────────────────────────────────────────────────────────────

    /// Calling prefetch twice in the window issues the BN request only once.
    #[tokio::test]
    async fn test_prefetch_idempotent() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/eth/v1/validator/duties/sync/{}", PERIOD)))
            .respond_with(ResponseTemplate::new(200).set_body_json(sync_duties_response()))
            .expect(1)
            .mount(&server)
            .await;

        let service = build_service_no_validators(&server.uri()).await;

        // Two calls in the lookahead window — BN endpoint must only be hit once
        service.maybe_prefetch_next_sync_period(PERIOD - 2).await;
        service.maybe_prefetch_next_sync_period(PERIOD - 1).await;
        // wiremock asserts expect(1) on drop
    }

    // ──────────────────────────────────────────────────────────────────────────
    // test_subnet_subscriptions_submitted_in_window (RED → GREEN)
    // ──────────────────────────────────────────────────────────────────────────

    /// `maybe_prefetch_next_sync_period` does NOT call the beacon committee subscription
    /// endpoint — the attester duty cache for `next_period_first_epoch` is always empty
    /// at epoch PERIOD-2, so any subscription call would be a no-op.  The coordinator's
    /// normal epoch-boundary path submits subscriptions at epoch PERIOD-1 (still within
    /// the two-epoch lookahead window) when the cache is populated.
    ///
    /// This test asserts the prefetch calls the sync-duty endpoint exactly once and
    /// never touches the subscription endpoint.
    #[tokio::test]
    async fn test_subnet_subscriptions_submitted_in_window() {
        let server = MockServer::start().await;

        // Sync committee duties for the next period — must fire exactly once.
        Mock::given(method("POST"))
            .and(path(format!("/eth/v1/validator/duties/sync/{}", PERIOD)))
            .respond_with(ResponseTemplate::new(200).set_body_json(sync_duties_response()))
            .expect(1)
            .mount(&server)
            .await;

        // The beacon committee subscription endpoint must NOT be called by the prefetch:
        // attester duties for the next period's first epoch are not yet cached at PERIOD-2.
        Mock::given(method("POST"))
            .and(path("/eth/v1/validator/beacon_committee_subscriptions"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let service = build_service_no_validators(&server.uri()).await;

        // Trigger prefetch at the second-to-last epoch of period 0
        service.maybe_prefetch_next_sync_period(PERIOD - 2).await;
        // wiremock asserts expect(1) for sync duties and expect(0) for subscriptions on drop
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Integration: fetch_epoch_duties triggers prefetch in window
    // ──────────────────────────────────────────────────────────────────────────

    /// `fetch_epoch_duties` at an epoch in the lookahead window triggers the prefetch,
    /// causing the BN to be queried for the next period's duties.
    #[tokio::test]
    async fn test_fetch_epoch_duties_triggers_prefetch_in_window() {
        let server = MockServer::start().await;
        let current_epoch = PERIOD - 2;
        mount_warm_up_routes(&server, current_epoch).await;

        let service = build_service_no_validators(&server.uri()).await;
        service.fetch_epoch_duties(current_epoch).await;

        assert_eq!(
            next_period_fetches(&server).await,
            1,
            "At epoch PERIOD - 2, the warm-up must prefetch the duties of the next period one time."
        );
    }

    /// The routes of one warm-up at `current_epoch` with no validators: the
    /// attester, proposer and sync duties of `current_epoch`, and the sync
    /// duties of the next period.
    async fn mount_warm_up_routes(server: &MockServer, current_epoch: u64) {
        Mock::given(method("POST"))
            .and(path(format!("/eth/v1/validator/duties/attester/{}", current_epoch)))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "dependent_root": "0x0000000000000000000000000000000000000000000000000000000000000000",
                "execution_optimistic": false,
                "data": []
            })))
            .mount(server)
            .await;

        Mock::given(method("GET"))
            .and(path(format!("/eth/v1/validator/duties/proposer/{}", current_epoch)))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "dependent_root": "0x0000000000000000000000000000000000000000000000000000000000000000",
                "execution_optimistic": false,
                "data": []
            })))
            .mount(server)
            .await;

        // Sync duties of the current period (period 0)
        Mock::given(method("POST"))
            .and(path(format!("/eth/v1/validator/duties/sync/{}", current_epoch)))
            .respond_with(ResponseTemplate::new(200).set_body_json(sync_duties_response()))
            .mount(server)
            .await;

        // Prefetch: sync duties for next period (period 1, first epoch = PERIOD = 256)
        Mock::given(method("POST"))
            .and(path(format!("/eth/v1/validator/duties/sync/{}", PERIOD)))
            .respond_with(ResponseTemplate::new(200).set_body_json(sync_duties_response()))
            .mount(server)
            .await;
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Epoch-boundary summary: single-pass counts match dual-loop baseline
    // ──────────────────────────────────────────────────────────────────────────

    /// RF6-27: collapsing the two 32-slot loops into one pass must not change
    /// the attester/proposer/sync counts that feed `Epoch boundary summary`.
    /// The epoch is the last epoch of period 0, and period 1 has a different
    /// committee: the sync count is that of period 0, also at slot 8191.
    #[tokio::test]
    async fn test_epoch_boundary_summary_counts_match_dual_loop() {
        use bn_manager::{
            AttesterDutiesResponse, AttesterDuty, MockBeaconNodeClient, ProposerDutiesResponse,
            ProposerDuty, SyncCommitteeDutiesResponse,
        };
        use eth_types::SyncCommitteeDuty;

        let epoch = PERIOD - 1;
        let slot_base = epoch * SLOTS_PER_EPOCH;
        // 3 attester duties on two slots (2 + 1), 2 proposer slots, 1 sync duty.
        let attester_data = vec![
            AttesterDuty {
                pubkey: "0xpk1".into(),
                validator_index: "1".into(),
                committee_index: "0".into(),
                committee_length: "128".into(),
                committees_at_slot: "64".into(),
                validator_committee_index: "0".into(),
                slot: slot_base.to_string(),
            },
            AttesterDuty {
                pubkey: "0xpk2".into(),
                validator_index: "2".into(),
                committee_index: "1".into(),
                committee_length: "128".into(),
                committees_at_slot: "64".into(),
                validator_committee_index: "1".into(),
                slot: slot_base.to_string(),
            },
            AttesterDuty {
                pubkey: "0xpk1".into(),
                validator_index: "1".into(),
                committee_index: "0".into(),
                committee_length: "128".into(),
                committees_at_slot: "64".into(),
                validator_committee_index: "0".into(),
                slot: (slot_base + 5).to_string(),
            },
        ];
        let proposer_data = vec![
            ProposerDuty {
                pubkey: "0xpk1".into(),
                validator_index: "1".into(),
                slot: slot_base.to_string(),
            },
            ProposerDuty {
                pubkey: "0xpk2".into(),
                validator_index: "2".into(),
                slot: (slot_base + 7).to_string(),
            },
        ];
        let sync_duty = |validator_index| SyncCommitteeDuty {
            pubkey: [0x11; 48],
            validator_index,
            validator_sync_committee_indices: vec![0],
        };
        let sync_data = vec![sync_duty(1)];
        let next_sync_data = vec![sync_duty(1), sync_duty(2)];

        let beacon = Arc::new(
            MockBeaconNodeClient::new()
                .with_get_attester_duties({
                    let data = attester_data.clone();
                    move |_epoch, _indices| {
                        Ok(AttesterDutiesResponse {
                            dependent_root: "0xdeproot".into(),
                            execution_optimistic: false,
                            data: data.clone(),
                        })
                    }
                })
                .with_get_proposer_duties({
                    let data = proposer_data.clone();
                    move |_epoch| {
                        Ok(ProposerDutiesResponse {
                            dependent_root: "0xdeproot".into(),
                            execution_optimistic: false,
                            data: data.clone(),
                        })
                    }
                })
                .with_post_sync_committee_duties(move |epoch, _indices| {
                    let data = if epoch < PERIOD { &sync_data } else { &next_sync_data };
                    Ok(SyncCommitteeDutiesResponse {
                        execution_optimistic: false,
                        data: data.clone(),
                    })
                }),
        ) as Arc<dyn BeaconNodeClient>;

        let indices = vec!["1".to_string(), "2".to_string()];
        // Upcast: wide object only.
        let duty_tracker = Arc::new(DutyTracker::for_test(beacon.clone(), indices));
        duty_tracker.fetch_duties_for_epoch(epoch).await.unwrap();
        duty_tracker.fetch_proposer_duties(epoch).await.unwrap();
        duty_tracker.fetch_sync_committee_duties(epoch).await.unwrap();
        duty_tracker.fetch_sync_committee_duties(PERIOD).await.unwrap();

        let composite = Arc::new(CompositeSigner::new(LocalSigner::new(KeyManager::new())));
        let slashing_db = Arc::new(SlashingDb::open_in_memory().unwrap());
        let signer = Arc::new(
            SignerService::for_test(composite, slashing_db).with_enablement(always_enabled()),
        );
        let pubkey_map = Arc::new(parking_lot::RwLock::new(HashMap::new()));
        let validator_store = Arc::new(ValidatorStore::new([0xffu8; 20], 30_000_000));
        let service = DutyManagementService::new(
            signer,
            beacon,
            duty_tracker.clone(),
            validator_store,
            pubkey_map,
            crate::pubkey_index::PubkeyIndexRegistry::shared(),
            make_config(),
            Arc::default(),
            RvcMetrics::for_test(),
        );

        let single_pass = service.epoch_boundary_summary_counts(epoch).await;

        // Dual-loop baseline: the pre-RF6-27 shape (two separate 32-slot walks).
        let mut dual_attester = 0usize;
        for slot_offset in 0..SLOTS_PER_EPOCH {
            let slot = epoch * SLOTS_PER_EPOCH + slot_offset;
            dual_attester += duty_tracker.get_duties_for_slot(slot).await.len();
        }
        let mut dual_proposer = 0usize;
        for slot_offset in 0..SLOTS_PER_EPOCH {
            let slot = epoch * SLOTS_PER_EPOCH + slot_offset;
            if duty_tracker.get_proposer_duty(slot).await.is_some() {
                dual_proposer += 1;
            }
        }
        let period_sync = duty_tracker.get_sync_committee_duties_for_period(0).await;
        let dual_sync = period_sync.map_or(0, |duties| duties.len());

        assert_eq!(
            single_pass,
            (3, 2, 1),
            "The summary of epoch 255 must count the 3 attester duties, the 2 proposer duties and \
             the 1 sync duty of period 0."
        );
        assert_eq!(
            single_pass,
            (dual_attester, dual_proposer, dual_sync),
            "The single pass must give the counts of the two loops."
        );
    }

    // ──────────────────────────────────────────────────────────────────────────
    // #622: gate PTC duty fetch on Gloas fork epoch
    // ──────────────────────────────────────────────────────────────────────────

    fn empty_dependent_root_response<T>() -> beacon::DependentRootResponse<Vec<T>> {
        beacon::DependentRootResponse {
            dependent_root: "0xdeproot".into(),
            execution_optimistic: false,
            data: Vec::new(),
        }
    }

    fn gloas_gated_ptc_mock() -> Arc<bn_manager::MockBeaconNodeClient> {
        Arc::new(
            bn_manager::MockBeaconNodeClient::new()
                .with_get_attester_duties(|_e, _i| Ok(empty_dependent_root_response()))
                .with_get_proposer_duties(|_e| Ok(empty_dependent_root_response()))
                .with_post_ptc_duties(|_e, _i| Ok(empty_dependent_root_response()))
                .with_post_sync_committee_duties(|_e, _i| {
                    Ok(beacon::ExecutionOptimisticResponse {
                        execution_optimistic: false,
                        data: Vec::new(),
                    })
                }),
        )
    }

    fn make_config_with_gloas(gloas_epoch: u64) -> OrchestratorConfig {
        let mut schedule = (*make_fork_schedule()).clone();
        schedule.fulu_fork_epoch = 0;
        schedule.gloas_fork_epoch = gloas_epoch;
        OrchestratorConfig::new([0xaa; 32], Arc::new(schedule))
    }

    fn build_service_with_mock(
        mock: Arc<bn_manager::MockBeaconNodeClient>,
        config: OrchestratorConfig,
    ) -> DutyManagementService {
        let beacon = mock.clone() as Arc<dyn BeaconNodeClient>;
        let duty_tracker = Arc::new(DutyTracker::for_test(beacon.clone(), vec!["1".to_string()]));
        let composite = Arc::new(CompositeSigner::new(LocalSigner::new(KeyManager::new())));
        let slashing_db = Arc::new(SlashingDb::open_in_memory().unwrap());
        let signer = Arc::new(
            SignerService::for_test(composite, slashing_db).with_enablement(always_enabled()),
        );
        let pubkey_map = Arc::new(parking_lot::RwLock::new(HashMap::new()));
        let validator_store = Arc::new(ValidatorStore::new([0xffu8; 20], 30_000_000));
        DutyManagementService::new(
            signer,
            beacon,
            duty_tracker,
            validator_store,
            pubkey_map,
            crate::pubkey_index::PubkeyIndexRegistry::shared(),
            config,
            Arc::default(),
            RvcMetrics::for_test(),
        )
    }

    const REORG_EPOCH: u64 = 10;
    const ROOT_A: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ROOT_B: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// A service whose tracker follows the mock's admission generation, with
    /// root A cached for the two epochs that a check at `REORG_EPOCH` reads.
    struct ProposerReorgFixture {
        service: DutyManagementService,
        generation: Arc<std::sync::atomic::AtomicU64>,
        roots: Arc<parking_lot::Mutex<HashMap<u64, &'static str>>>,
    }

    impl ProposerReorgFixture {
        async fn seeded() -> Self {
            let roots = Arc::new(parking_lot::Mutex::new(HashMap::from([
                (REORG_EPOCH, ROOT_A),
                (REORG_EPOCH + 1, ROOT_A),
            ])));
            let answers = Arc::clone(&roots);
            let mock = Arc::new(
                bn_manager::MockBeaconNodeClient::new()
                    .with_get_attester_duties(|_e, _i| Ok(empty_dependent_root_response()))
                    .with_get_proposer_duties(move |epoch| {
                        Ok(beacon::DependentRootResponse {
                            dependent_root: answers.lock()[&epoch].to_string(),
                            execution_optimistic: false,
                            data: Vec::new(),
                        })
                    }),
            );
            let generation = mock.track_admission();
            let service = build_service_with_mock(mock, make_config());
            for epoch in [REORG_EPOCH, REORG_EPOCH + 1] {
                service.duty_tracker.fetch_proposer_duties(epoch).await.expect("seed root A");
            }
            Self { service, generation, roots }
        }

        /// The beacon node answers `root` for `epoch` from now on.
        fn answer(&self, epoch: u64, root: &'static str) {
            self.roots.lock().insert(epoch, root);
        }

        /// Runs the check at `REORG_EPOCH`. The admission generation moves
        /// at each `(epoch, point)` of `revocations`. Returns the root-change
        /// flag.
        async fn check_with_revocations(&self, revocations: &[(u64, ProposerReorgPoint)]) -> bool {
            let generation = Arc::clone(&self.generation);
            let at = revocations.to_vec();
            PROPOSER_REORG_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |epoch, point| {
                    if at.contains(&(epoch, point)) {
                        generation.fetch_add(1, Ordering::SeqCst);
                    }
                }));
            });
            let changed = AtomicBool::new(false);
            self.service.check_reorg_at_epoch_boundary(REORG_EPOCH, &changed).await;
            PROPOSER_REORG_HOOK.with(|hook| hook.borrow_mut().take());
            let moved = self.generation.load(Ordering::SeqCst);
            assert_eq!(moved, revocations.len() as u64, "each revocation point was reached");
            changed.load(Ordering::Acquire)
        }

        fn reorgs(&self) -> u64 {
            self.service.metrics.duty_reorg_detected.with_label_values(&["proposer"]).get()
        }

        async fn cached_root(&self, epoch: u64) -> Option<String> {
            self.service.duty_tracker.get_cached_proposer_dependent_root(epoch).await
        }
    }

    /// Harper N1 / RSA N5 (#975 R1): a revocation after the proposer sample
    /// makes the refresh refill the epoch. A refill with the sampled root is
    /// not a root change: no flag and no reorg count.
    #[tokio::test]
    async fn a_revocation_refill_with_the_sampled_proposer_root_is_not_a_root_change() {
        let f = ProposerReorgFixture::seeded().await;
        let reorgs = f.reorgs();

        let changed =
            f.check_with_revocations(&[(REORG_EPOCH, ProposerReorgPoint::AfterSample)]).await;

        assert!(!changed, "a same-root refill must not owe the preferences step a re-sign");
        assert_eq!(f.reorgs() - reorgs, 0, "a same-root refill is not a reorg");
        assert_eq!(f.cached_root(REORG_EPOCH).await.as_deref(), Some(ROOT_A), "refilled");
    }

    /// Review of #1214: a second revocation lands after the same-root refill
    /// and before the caller uses the refresh result. The caller compares the
    /// root that the refresh cached, so it sees no root change and counts no
    /// reorg, though a cache read now finds nothing.
    #[tokio::test]
    async fn a_revocation_after_a_same_root_refill_is_not_a_root_change() {
        let f = ProposerReorgFixture::seeded().await;
        let reorgs = f.reorgs();

        let changed = f
            .check_with_revocations(&[
                (REORG_EPOCH, ProposerReorgPoint::AfterSample),
                (REORG_EPOCH, ProposerReorgPoint::AfterRefresh),
            ])
            .await;

        assert!(!changed, "the refill had the sampled root");
        assert_eq!(f.reorgs() - reorgs, 0, "a same-root refill is not a reorg");
        assert_eq!(f.cached_root(REORG_EPOCH).await, None, "the second revocation hides it");
    }

    /// A refill after a revocation that brings a new root is a root change.
    #[tokio::test]
    async fn a_revocation_refill_with_a_new_proposer_root_is_a_root_change() {
        let f = ProposerReorgFixture::seeded().await;
        f.answer(REORG_EPOCH, ROOT_B);
        let reorgs = f.reorgs();

        let changed =
            f.check_with_revocations(&[(REORG_EPOCH, ProposerReorgPoint::AfterSample)]).await;

        assert!(changed, "root B over the sampled root A owes the preferences step a re-sign");
        assert_eq!(f.reorgs() - reorgs, 1);
        assert_eq!(f.cached_root(REORG_EPOCH).await.as_deref(), Some(ROOT_B));
    }

    /// Epoch E changes root with no revocation. A revocation then lands after
    /// the sample of E+1, whose refill has the sampled root. The flag that E
    /// set stays set, and only E counts as a reorg.
    #[tokio::test]
    async fn a_same_root_refill_keeps_the_root_change_of_the_epoch_before() {
        let f = ProposerReorgFixture::seeded().await;
        f.answer(REORG_EPOCH, ROOT_B);
        let reorgs = f.reorgs();

        let changed =
            f.check_with_revocations(&[(REORG_EPOCH + 1, ProposerReorgPoint::AfterSample)]).await;

        assert!(changed, "the E+1 refill must not clear the change that E owes");
        assert_eq!(f.reorgs() - reorgs, 1, "only E is a reorg");
        assert_eq!(f.cached_root(REORG_EPOCH + 1).await.as_deref(), Some(ROOT_A), "refilled");
    }

    /// Pre-Gloas epochs must not POST duties/ptc (avoids BN 500 → ERROR spam).
    #[tokio::test]
    async fn test_fetch_epoch_duties_skips_ptc_before_gloas() {
        let gloas_epoch = 100u64;
        let mock = gloas_gated_ptc_mock();
        let service = build_service_with_mock(mock.clone(), make_config_with_gloas(gloas_epoch));

        for epoch in [gloas_epoch - 3, gloas_epoch - 2, gloas_epoch - 1] {
            assert!(
                ForkName::from_epoch(epoch, &service.config.fork_schedule) < ForkName::Gloas,
                "fixture epoch {epoch} must be pre-Gloas"
            );
            service.fetch_epoch_duties(epoch).await;
        }

        assert!(
            mock.post_ptc_duties_calls().is_empty(),
            "pre-Gloas fetch_epoch_duties must issue zero post_ptc_duties calls, got {:?}",
            mock.post_ptc_duties_calls()
        );
        // Attester/proposer/sync still fetched for each pre-Gloas epoch.
        assert_eq!(mock.get_attester_duties_calls().len(), 3);
        assert_eq!(mock.get_proposer_duties_calls().len(), 3);
    }

    /// Once Gloas is active, PTC duties are fetched as before.
    #[tokio::test]
    async fn test_fetch_epoch_duties_fetches_ptc_at_and_after_gloas() {
        let gloas_epoch = 100u64;
        let mock = gloas_gated_ptc_mock();
        let service = build_service_with_mock(mock.clone(), make_config_with_gloas(gloas_epoch));

        service.fetch_epoch_duties(gloas_epoch).await;
        service.fetch_epoch_duties(gloas_epoch + 1).await;

        let ptc_epochs: Vec<u64> =
            mock.post_ptc_duties_calls().into_iter().map(|(epoch, _)| epoch).collect();
        assert_eq!(
            ptc_epochs,
            vec![gloas_epoch, gloas_epoch + 1],
            "Gloas+ epochs must POST duties/ptc"
        );
    }

    /// Coordinator prefetches `current_epoch + 1`; the first Gloas epoch must
    /// still be requested during the last pre-Gloas epoch.
    #[tokio::test]
    async fn test_fetch_epoch_duties_prefetches_first_gloas_epoch() {
        let gloas_epoch = 100u64;
        let mock = gloas_gated_ptc_mock();
        let service = build_service_with_mock(mock.clone(), make_config_with_gloas(gloas_epoch));

        // Mirror coordinator post-duty: fetch current and next.
        let current = gloas_epoch - 1;
        service.fetch_epoch_duties(current).await;
        service.fetch_epoch_duties(current + 1).await;

        let ptc_epochs: Vec<u64> =
            mock.post_ptc_duties_calls().into_iter().map(|(epoch, _)| epoch).collect();
        assert_eq!(
            ptc_epochs,
            vec![gloas_epoch],
            "boundary prefetch must request only the first Gloas epoch, got {ptc_epochs:?}"
        );
    }

    /// #1114: a refused prefetch is silent, and it is tried again until the
    /// beacon node answers. Another error is still logged.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_refused_ptc_prefetch_is_silent_and_is_tried_again() {
        let gloas_epoch = 100u64;
        let answer = Arc::new(parking_lot::Mutex::new(Err(BeaconError::PtcDutiesBeforeFork)));
        let current = Arc::clone(&answer);
        let mock = Arc::new(
            bn_manager::MockBeaconNodeClient::new()
                .with_get_attester_duties(|_e, _i| Ok(empty_dependent_root_response()))
                .with_get_proposer_duties(|_e| Ok(empty_dependent_root_response()))
                .with_post_ptc_duties(move |_e, _i| {
                    std::mem::replace(&mut *current.lock(), Err(BeaconError::PtcDutiesBeforeFork))
                }),
        );
        let service = build_service_with_mock(mock.clone(), make_config_with_gloas(gloas_epoch));
        for _slot in 0..2 {
            service.fetch_epoch_duties(gloas_epoch).await;
        }
        service.check_reorg_at_epoch_boundary(gloas_epoch - 1, &AtomicBool::default()).await;
        assert_eq!(mock.post_ptc_duties_calls().len(), 3, "each call asks again");
        assert!(!logs_contain("Failed to fetch PTC duties"));
        assert!(!logs_contain("Failed to check PTC dependent root"));

        let message = "PTC duties for the Gloas fork epoch 100 are not available until the fork";
        *answer.lock() = Err(BeaconError::ApiError { status: 400, message: message.to_string() });
        service.fetch_epoch_duties(gloas_epoch).await;
        assert!(logs_contain("Failed to fetch PTC duties"));

        *answer.lock() = Ok(empty_dependent_root_response());
        service.fetch_epoch_duties(gloas_epoch).await;
        assert!(service.duty_tracker.is_ptc_epoch_cached(gloas_epoch).await);
    }

    /// A PTC refresh returns `Ok(true)` for a root change, and also for a
    /// refill of an entry that a revocation made stale after the caller read
    /// the old root. Only a change of root is a reorg (#985).
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_ptc_refill_after_a_revocation_is_not_a_reorg() {
        let gloas_epoch = 100u64;
        for (case, seeded, revoked, refill_root, want) in [
            ("uncached", false, false, "0xroot_a", 0),
            ("revoked, same root", true, true, "0xroot_a", 0),
            ("revoked, new root", true, true, "0xroot_b", 1),
            ("not revoked, new root", true, false, "0xroot_b", 1),
        ] {
            let answers = std::sync::atomic::AtomicUsize::new(usize::from(!seeded));
            let mock = Arc::new(
                bn_manager::MockBeaconNodeClient::new()
                    .with_get_attester_duties(|_e, _i| Ok(empty_dependent_root_response()))
                    .with_get_proposer_duties(|_e| Ok(empty_dependent_root_response()))
                    .with_post_ptc_duties(move |_e, _i| {
                        let first = answers.fetch_add(1, Ordering::SeqCst) == 0;
                        let root = if first { "0xroot_a" } else { refill_root };
                        Ok(beacon::DependentRootResponse {
                            dependent_root: root.into(),
                            execution_optimistic: false,
                            data: Vec::new(),
                        })
                    }),
            );
            let generation = mock.track_admission();
            let service =
                build_service_with_mock(mock.clone(), make_config_with_gloas(gloas_epoch));
            let reorgs = || service.metrics.duty_reorg_detected.with_label_values(&["ptc"]).get();
            if seeded {
                service.duty_tracker.fetch_ptc_duties_for_epoch(gloas_epoch).await.expect(case);
            }
            let bump = Arc::clone(&generation);
            BEFORE_PTC_REFRESH.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    if revoked {
                        bump.fetch_add(1, Ordering::SeqCst);
                    }
                }));
            });
            let before = reorgs();

            service.check_reorg_at_epoch_boundary(gloas_epoch - 1, &AtomicBool::default()).await;
            BEFORE_PTC_REFRESH.with(|hook| hook.borrow_mut().take());

            assert_eq!(reorgs() - before, want, "{case}: PTC reorgs counted");
            assert_eq!(
                generation.load(Ordering::SeqCst),
                u64::from(revoked),
                "{case}: revocations"
            );
            let requests = mock.post_ptc_duties_calls().len();
            assert_eq!(requests, 1 + usize::from(seeded), "{case}: the refresh asked the BN");
            assert_eq!(
                service.duty_tracker.get_cached_ptc_dependent_root(gloas_epoch).await.as_deref(),
                Some(refill_root),
                "{case}: the refresh answer is cached"
            );
        }
        logs_assert(|lines: &[&str]| {
            match lines
                .iter()
                .filter(|l| l.contains("Reorg detected: PTC duties refetched"))
                .count()
            {
                2 => Ok(()),
                n => Err(format!("want one PTC reorg WARN for each root change, got {n}")),
            }
        });
    }

    /// Reorg checks must not POST duties/ptc for pre-Gloas epochs either.
    #[tokio::test]
    async fn test_check_reorg_skips_ptc_before_gloas() {
        let gloas_epoch = 100u64;
        let mock = gloas_gated_ptc_mock();
        let service = build_service_with_mock(mock.clone(), make_config_with_gloas(gloas_epoch));

        // Epoch boundary at gloas-2 checks epochs gloas-2 and gloas-1 (both pre-Gloas).
        service.check_reorg_at_epoch_boundary(gloas_epoch - 2, &AtomicBool::default()).await;

        assert!(
            mock.post_ptc_duties_calls().is_empty(),
            "pre-Gloas reorg check must issue zero post_ptc_duties calls, got {:?}",
            mock.post_ptc_duties_calls()
        );

        // Boundary into Gloas: current pre-Gloas skipped, next (Gloas) fetched.
        service.check_reorg_at_epoch_boundary(gloas_epoch - 1, &AtomicBool::default()).await;
        let ptc_epochs: Vec<u64> =
            mock.post_ptc_duties_calls().into_iter().map(|(epoch, _)| epoch).collect();
        assert_eq!(
            ptc_epochs,
            vec![gloas_epoch],
            "reorg boundary must prefetch first Gloas epoch only, got {ptc_epochs:?}"
        );
    }

    /// Unscheduled Gloas (`u64::MAX`, `ForkSchedule::unscheduled_gloas` / fork.rs:86)
    /// must never POST duties/ptc on the fetch path for ordinary epochs.
    #[tokio::test]
    async fn test_fetch_epoch_duties_skips_ptc_when_gloas_unscheduled() {
        let mock = gloas_gated_ptc_mock();
        let service = build_service_with_mock(mock.clone(), make_config_with_gloas(u64::MAX));
        assert_eq!(
            service.config.fork_schedule.gloas_fork_epoch,
            u64::MAX,
            "fixture must use the unset/default Gloas sentinel"
        );

        // Ordinary epochs only: epoch×SLOTS_PER_EPOCH overflows near u64::MAX.
        for epoch in [0u64, 10, 100, 1_000_000] {
            assert!(
                ForkName::from_epoch(epoch, &service.config.fork_schedule) < ForkName::Gloas,
                "epoch {epoch} must stay pre-Gloas when gloas_fork_epoch is u64::MAX"
            );
            service.fetch_epoch_duties(epoch).await;
        }

        assert!(
            mock.post_ptc_duties_calls().is_empty(),
            "unscheduled Gloas must issue zero post_ptc_duties calls, got {:?}",
            mock.post_ptc_duties_calls()
        );
    }

    /// Unscheduled Gloas must also skip PTC on the reorg-check path.
    #[tokio::test]
    async fn test_check_reorg_skips_ptc_when_gloas_unscheduled() {
        let mock = gloas_gated_ptc_mock();
        let service = build_service_with_mock(mock.clone(), make_config_with_gloas(u64::MAX));
        assert_eq!(service.config.fork_schedule.gloas_fork_epoch, u64::MAX);

        service.check_reorg_at_epoch_boundary(10, &AtomicBool::default()).await;
        service.check_reorg_at_epoch_boundary(1_000_000, &AtomicBool::default()).await;

        assert!(
            mock.post_ptc_duties_calls().is_empty(),
            "unscheduled Gloas reorg check must issue zero post_ptc_duties calls, got {:?}",
            mock.post_ptc_duties_calls()
        );
    }

    // ──────────────────────────────────────────────────────────────────────────
    // W4-E3c R1 (Harper B5): no admitted beacon node is nothing to send
    // ──────────────────────────────────────────────────────────────────────────

    /// [`build_service_with_mock`] with `local` as an enabled local key that
    /// the signer holds, and an attester duty for it at slot 1 of each epoch.
    async fn build_subscribing_service(
        local: crypto::SecretKey,
    ) -> (DutyManagementService, Arc<bn_manager::MockBeaconNodeClient>) {
        let pubkey = local.public_key();
        let pk_bytes = pubkey.to_bytes();
        let pk_hex = format!("0x{}", hex::encode(pk_bytes));
        let mock = Arc::new(
            bn_manager::MockBeaconNodeClient::new()
                .with_get_attester_duties(move |epoch, _indices| {
                    Ok(beacon::DependentRootResponse {
                        dependent_root: "0xdeproot".into(),
                        execution_optimistic: false,
                        data: vec![beacon::AttesterDuty {
                            pubkey: pk_hex.clone(),
                            validator_index: "1".to_string(),
                            committee_index: "0".to_string(),
                            committee_length: "8".to_string(),
                            committees_at_slot: "1".to_string(),
                            validator_committee_index: "0".to_string(),
                            slot: (epoch * SLOTS_PER_EPOCH + 1).to_string(),
                        }],
                    })
                })
                .with_submit_beacon_committee_subscriptions(|_subscriptions| Ok(())),
        );
        mock.track_admission();
        let beacon = mock.clone() as Arc<dyn BeaconNodeClient>;
        let duty_tracker = Arc::new(DutyTracker::for_test(beacon.clone(), vec!["1".to_string()]));
        duty_tracker.fetch_duties_for_epoch(1).await.expect("seed attester duties");
        let mut key_manager = KeyManager::new();
        key_manager.insert(local);
        let composite = Arc::new(CompositeSigner::new(LocalSigner::new(key_manager)));
        let slashing_db = Arc::new(SlashingDb::open_in_memory().expect("slashing db"));
        let signer = Arc::new(
            SignerService::for_test(composite, slashing_db).with_enablement(always_enabled()),
        );
        let pubkey_map = Arc::new(parking_lot::RwLock::new(HashMap::from([(pk_bytes, pubkey)])));
        let validator_store = Arc::new(ValidatorStore::new([0xffu8; 20], 30_000_000));
        validator_store
            .add_validator(validator_store::ValidatorConfig::new(pk_bytes))
            .expect("add validator");
        let service = DutyManagementService::new(
            signer,
            beacon,
            duty_tracker,
            validator_store,
            pubkey_map,
            crate::pubkey_index::PubkeyIndexRegistry::shared(),
            make_config(),
            Arc::default(),
            RvcMetrics::for_test(),
        );
        (service, mock)
    }

    /// With the admission of every beacon node revoked, the cached duty of an
    /// enabled local key is skipped before its selection proof: the call is
    /// `Ok`, with no subscription POST. Control: the same service over an
    /// admitting beacon node POSTs that duty.
    #[tokio::test]
    #[tracing_test::traced_test]
    async fn test_subscriptions_with_admission_revoked_send_nothing() {
        let local = crypto::SecretKey::generate();
        let pk_bytes = local.public_key().to_bytes();
        let (mut service, mock) = build_subscribing_service(local).await;
        assert!(service.validator_store.is_signing_enabled(&pk_bytes), "the key is enabled");
        assert_eq!(service.duty_tracker.get_duties_for_slot(33).await.len(), 1, "duty cached");

        let manager = bn_manager::BnManager::for_test(bn_manager::BnManagerConfig::new(vec![
            "http://127.0.0.1:9".to_string(),
        ]))
        .expect("bn manager");
        assert!(BeaconNodeClient::duty_fence(&manager).is_ok(), "a new manager starts admitted");
        manager.testing_revoke_admission(0);
        assert!(
            matches!(
                BeaconNodeClient::duty_fence(&manager),
                Err(bn_manager::BeaconError::NoAdmittedNode)
            ),
            "its only node is revoked"
        );
        let revoked = Arc::new(manager) as Arc<dyn BeaconNodeClient>;
        let admitting = std::mem::replace(&mut service.beacon, revoked);

        let outcome = service.submit_committee_subscriptions(1).await;

        assert!(matches!(outcome, Ok(())), "nothing to send is Ok: {outcome:?}");
        assert_eq!(service.selection_proofs.lookups(), 0, "a revoked admission makes no lookup");
        logs_assert(|lines: &[&str]| {
            let count = |text: &str| lines.iter().filter(|line| line.contains(text)).count();
            let skipped = count("skipping committee subscription: beacon node admission revoked");
            let posted = count("Sent committee subscriptions")
                + count("Failed to send committee subscriptions")
                + count("Committee subscription timed out");
            match (skipped, posted) {
                (1, 0) => Ok(()),
                other => Err(format!("(skipped, posted) = {other:?}, want (1, 0)")),
            }
        });

        service.beacon = admitting;
        let outcome = service.submit_committee_subscriptions(1).await;

        assert!(matches!(outcome, Ok(())), "control: {outcome:?}");
        assert_eq!(service.selection_proofs.lookups(), 1, "control: one lookup for the duty");
        let posts = mock
            .call_stamps()
            .iter()
            .filter(|stamp| {
                stamp.method == bn_manager::MockMethod::SubmitBeaconCommitteeSubscriptions
            })
            .count();
        assert_eq!(posts, 1, "control: an admitting beacon node gets the duty's POST");
    }

    /// W4-E8a3: the store gate runs first. A disabled key reads no admission
    /// fence and makes no cache lookup, so a ready proof or an owner in flight
    /// cannot give it a subscription (RSA N2, #1038 R1 and R2). Control: the
    /// enabled key reads one fence, makes one lookup and POSTs.
    #[tokio::test]
    async fn test_disabled_key_makes_no_selection_proof_lookup() {
        let local = crypto::SecretKey::generate();
        let pk_bytes = local.public_key().to_bytes();
        let (service, mock) = build_subscribing_service(local).await;
        service.validator_store.set_enabled(&pk_bytes, false);

        let outcome = service.submit_committee_subscriptions(1).await;

        assert!(matches!(outcome, Ok(())), "nothing to send is Ok: {outcome:?}");
        assert_eq!(mock.duty_fence_calls(), 0, "a disabled key reads no admission fence");
        assert_eq!(service.selection_proofs.lookups(), 0, "a disabled key makes no lookup");
        service.validator_store.set_enabled(&pk_bytes, true);
        let outcome = service.submit_committee_subscriptions(1).await;
        assert!(matches!(outcome, Ok(())), "control: {outcome:?}");
        assert_eq!(mock.duty_fence_calls(), 1, "control: one fence for the duty");
        assert_eq!(service.selection_proofs.lookups(), 1, "control: one lookup for the duty");
        let posts = mock
            .call_stamps()
            .iter()
            .filter(|stamp| {
                stamp.method == bn_manager::MockMethod::SubmitBeaconCommitteeSubscriptions
            })
            .count();
        assert_eq!(posts, 1, "control: the enabled key POSTs");
    }

    // ──────────────────────────────────────────────────────────────────────────
    // W4-E8b (#881): concurrent selection proofs and chunked subscription POSTs
    // ──────────────────────────────────────────────────────────────────────────

    use std::collections::VecDeque;
    use std::sync::atomic::AtomicUsize;

    use crate::orchestrator::dispatch::DispatchLimits;

    /// The epoch of the duties in [`ManyKeys`].
    const SUBSCRIBED_EPOCH: u64 = 1;

    type SignHook = Box<dyn FnOnce() + Send>;

    /// A remote BLS backend that waits 2 ms of paused time in each sign
    /// request. It records each sign request when it starts, counts the sign
    /// requests in flight, and runs the next queued hook at the start of a
    /// sign request.
    struct SlowRemote {
        proof: crypto::Signature,
        in_flight: AtomicUsize,
        peak: AtomicUsize,
        started: parking_lot::Mutex<Vec<[u8; 48]>>,
        hooks: parking_lot::Mutex<VecDeque<SignHook>>,
        held: parking_lot::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    }

    impl SlowRemote {
        fn new() -> Self {
            let key = crypto::SecretKey::from_bytes(&[0x11; 32])
                .expect("The fixed bytes must make a secret key.");
            Self {
                proof: key.sign(b"fixed selection proof"),
                in_flight: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
                started: parking_lot::Mutex::default(),
                hooks: parking_lot::Mutex::default(),
                held: parking_lot::Mutex::default(),
            }
        }

        /// Adds `hook` to the next sign request that has no hook. The hook runs
        /// at the start of that sign request.
        fn on_sign(&self, hook: impl FnOnce() + Send + 'static) {
            self.hooks.lock().push_back(Box::new(hook));
        }

        /// Holds the next sign request until the test sends on the returned
        /// sender.
        fn hold_next(&self) -> tokio::sync::oneshot::Sender<()> {
            let (release, held) = tokio::sync::oneshot::channel();
            *self.held.lock() = Some(held);
            release
        }

        fn started(&self) -> Vec<[u8; 48]> {
            self.started.lock().clone()
        }

        /// The highest number of sign requests in flight at the same time.
        fn peak(&self) -> usize {
            self.peak.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl crypto::Signer for SlowRemote {
        async fn sign(
            &self,
            _signing_root: &eth_types::Root,
            pubkey: &[u8; 48],
        ) -> Result<crypto::Signature, crypto::SigningError> {
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            let _in_flight = InFlightGuard(&self.in_flight);
            self.peak.fetch_max(now, Ordering::SeqCst);
            self.started.lock().push(*pubkey);
            let hook = self.hooks.lock().pop_front();
            if let Some(hook) = hook {
                hook();
            }
            let held = self.held.lock().take();
            if let Some(held) = held {
                let _ = held.await;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
            Ok(self.proof.clone())
        }

        fn public_keys(&self) -> Vec<[u8; 48]> {
            Vec::new()
        }
    }

    /// Lowers the count of sign requests in flight when the sign request
    /// ends, also when the caller drops it (Harper N4).
    struct InFlightGuard<'a>(&'a AtomicUsize);

    impl Drop for InFlightGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    type Answers = Vec<Result<(), beacon::BeaconError>>;

    /// The (validator index, slot) of each item of one subscription POST.
    type PostItems = Vec<(String, String)>;

    /// The slot of the duty of key `i` in [`ManyKeys`].
    fn duty_slot(i: usize) -> Slot {
        SUBSCRIBED_EPOCH * SLOTS_PER_EPOCH + i as u64 % SLOTS_PER_EPOCH
    }

    /// A service with `count` enabled keys that sign through one
    /// [`SlowRemote`]. Key `i` has one attester duty at slot offset `i % 32`
    /// of [`SUBSCRIBED_EPOCH`]. The beacon node records the items of each
    /// subscription POST that it answers, and `admission` is its admission
    /// generation.
    struct ManyKeys {
        service: DutyManagementService,
        mock: Arc<bn_manager::MockBeaconNodeClient>,
        remote: Arc<SlowRemote>,
        keys: Vec<[u8; 48]>,
        posts: Arc<parking_lot::Mutex<Vec<PostItems>>>,
        admission: Arc<std::sync::atomic::AtomicU64>,
    }

    impl ManyKeys {
        /// `answers[n]` is the answer to subscription POST `n`. A POST after
        /// the list gets `Ok`.
        async fn new(count: usize, config: OrchestratorConfig, answers: Answers) -> Self {
            Self::with_mock(count, config, answers, |mock| mock).await
        }

        /// [`Self::new`], with `setup` applied to the mock beacon node.
        async fn with_mock(
            count: usize,
            config: OrchestratorConfig,
            answers: Answers,
            setup: impl FnOnce(bn_manager::MockBeaconNodeClient) -> bn_manager::MockBeaconNodeClient,
        ) -> Self {
            let pubkeys: Vec<crypto::PublicKey> =
                (0..count).map(|_| crypto::SecretKey::generate().public_key()).collect();
            let duties: Vec<beacon::AttesterDuty> = pubkeys
                .iter()
                .enumerate()
                .map(|(i, pubkey)| beacon::AttesterDuty {
                    pubkey: format!("0x{}", hex::encode(pubkey.to_bytes())),
                    validator_index: i.to_string(),
                    committee_index: "0".to_string(),
                    committee_length: "128".to_string(),
                    committees_at_slot: "1".to_string(),
                    validator_committee_index: "0".to_string(),
                    slot: duty_slot(i).to_string(),
                })
                .collect();
            let posts = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let record = Arc::clone(&posts);
            let answers = parking_lot::Mutex::new(VecDeque::from(answers));
            let mock = Arc::new(setup(
                bn_manager::MockBeaconNodeClient::new()
                    .with_get_attester_duties(move |_epoch, _indices| {
                        Ok(beacon::DependentRootResponse {
                            dependent_root: "0xdeproot".into(),
                            execution_optimistic: false,
                            data: duties.clone(),
                        })
                    })
                    .with_submit_beacon_committee_subscriptions(move |subscriptions| {
                        let items = subscriptions
                            .iter()
                            .map(|s| (s.validator_index.clone(), s.slot.clone()));
                        record.lock().push(items.collect());
                        answers.lock().pop_front().unwrap_or(Ok(()))
                    }),
            ));
            let admission = mock.track_admission();
            let beacon = Arc::clone(&mock) as Arc<dyn BeaconNodeClient>;
            let indices = (0..count).map(|i| i.to_string()).collect();
            let duty_tracker = Arc::new(DutyTracker::for_test(beacon.clone(), indices));
            duty_tracker
                .fetch_duties_for_epoch(SUBSCRIBED_EPOCH)
                .await
                .expect("The duty fetch must return the duties.");
            let remote = Arc::new(SlowRemote::new());
            let composite = Arc::new(CompositeSigner::new(LocalSigner::new(KeyManager::new())));
            let validator_store = Arc::new(ValidatorStore::new([0xffu8; 20], 30_000_000));
            for pubkey in &pubkeys {
                composite.add_raw_remote_key(pubkey.to_bytes(), remote.clone());
                validator_store
                    .add_validator(validator_store::ValidatorConfig::new(pubkey.to_bytes()))
                    .expect("The store must add the key.");
            }
            let slashing_db = Arc::new(
                SlashingDb::open_in_memory().expect("The in-memory slashing database must open."),
            );
            // The store gate of `build_signer` (PR #1046). The signer reads the
            // store just before each backend call and again after it.
            let store = Arc::clone(&validator_store);
            let signer = Arc::new(
                SignerService::for_test(composite, slashing_db)
                    .with_enablement(always_enabled())
                    .with_store_gate(Arc::new(move |pubkey: &[u8; 48], _: signer::SigningDuty| {
                        store.is_signing_enabled(pubkey)
                    })),
            );
            let keys = pubkeys.iter().map(|pubkey| pubkey.to_bytes()).collect();
            let pubkey_map = pubkeys.into_iter().map(|pubkey| (pubkey.to_bytes(), pubkey));
            let service = DutyManagementService::new(
                signer,
                beacon,
                duty_tracker,
                validator_store,
                Arc::new(parking_lot::RwLock::new(pubkey_map.collect())),
                crate::pubkey_index::PubkeyIndexRegistry::shared(),
                config,
                Arc::default(),
                RvcMetrics::for_test(),
            );
            Self { service, mock, remote, keys, posts, admission }
        }

        /// The items of each answered subscription POST, in the sequence of
        /// the answers.
        fn posts(&self) -> Vec<PostItems> {
            self.posts.lock().clone()
        }

        fn post_sizes(&self) -> Vec<usize> {
            self.posts.lock().iter().map(Vec::len).collect()
        }

        /// The paused-clock instant at which each subscription POST started.
        fn post_starts(&self) -> Vec<tokio::time::Instant> {
            let stamps = self.mock.call_stamps().into_iter();
            stamps
                .filter(|stamp| {
                    stamp.method == bn_manager::MockMethod::SubmitBeaconCommitteeSubscriptions
                })
                .map(|stamp| stamp.at)
                .collect()
        }

        /// Checks that `posts` contain the duty of each key one time.
        fn assert_each_duty_once(&self, posts: &[PostItems], pass: &str) {
            let mut sent: Vec<_> = posts.iter().flatten().cloned().collect();
            sent.sort();
            let mut expected: Vec<_> =
                (0..self.keys.len()).map(|i| (i.to_string(), duty_slot(i).to_string())).collect();
            expected.sort();
            assert!(
                sent == expected,
                "{pass} must contain the validator index and the slot of each of the {} duties one time.",
                expected.len()
            );
        }

        /// The sizes of the answered subscription POSTs, from small to
        /// large. Concurrent POSTs can arrive in any sequence (Harper N2).
        fn sorted_post_sizes(&self) -> Vec<usize> {
            let mut sizes = self.post_sizes();
            sizes.sort_unstable();
            sizes
        }
    }

    fn refused(status: u16, message: &str) -> Result<(), beacon::BeaconError> {
        Err(beacon::BeaconError::ApiError { status, message: message.to_string() })
    }

    /// 655-AC1: 2,000 own duties sign through a signer that waits 2 ms for
    /// each sign request. The call must complete in less than 1 s of paused
    /// time. It must send 4 POSTs with a maximum of 512 duties in each POST.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_committee_subscriptions_for_2000_keys_finish_within_one_second() {
        let f = ManyKeys::new(2_000, make_config(), Vec::new()).await;

        let start = tokio::time::Instant::now();
        let outcome = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;
        let elapsed = start.elapsed();

        assert!(
            elapsed < Duration::from_secs(1),
            "The 2,000 subscriptions must complete in less than 1 s of paused time, not {elapsed:?}."
        );
        assert!(
            matches!(outcome, Ok(())),
            "The call must return Ok for 4 accepted POSTs: {outcome:?}"
        );
        assert_eq!(
            f.sorted_post_sizes(),
            [464, 512, 512, 512],
            "The 2,000 subscriptions must go in 4 POSTs with a maximum of 512 duties in each POST."
        );
        f.assert_each_duty_once(&f.posts(), "The 4 POSTs");
        assert_eq!(f.remote.started().len(), 2_000, "Each duty must sign one selection proof.");
        assert_eq!(f.remote.peak(), 32, "The peak number of sign requests must be 32.");
    }

    /// The sign cap is the lower value of 32 and `dispatch_limits.concurrency`.
    /// 40 duties sign 4 at a time with a concurrency of 4, and 32 at a time
    /// with a concurrency of 64.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn subscription_sign_cap_is_the_lower_of_32_and_the_dispatch_concurrency() {
        for (concurrency, peak) in [(4, 4), (64, 32)] {
            let limits = DispatchLimits::validated(concurrency, 2)
                .expect("The dispatch limits must pass validation.");
            let config = make_config().with_dispatch_limits(limits);
            let f = ManyKeys::new(40, config, Vec::new()).await;

            let outcome = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;

            assert!(
                matches!(outcome, Ok(())),
                "With a concurrency of {concurrency}, the call must return Ok: {outcome:?}"
            );
            assert_eq!(
                f.remote.started().len(),
                40,
                "With a concurrency of {concurrency}, each of the 40 duties must sign."
            );
            assert_eq!(
                f.remote.peak(),
                peak,
                "With a concurrency of {concurrency}, the peak number of sign requests must be {peak}."
            );
        }
    }

    /// The store gate and the admission fences stay in each per-duty future.
    /// Keys 0 to 3 have one duty each. The test reads the slots in sequence.
    ///
    /// Part 1 uses the mock beacon node. Key 1 is disabled, and the first
    /// sign request (key 0) moves the admission generation. After the move,
    /// the mock gives a new fence that holds. But the call read the duties
    /// before the move, and thus only key 0 signs. On the base code, the duty
    /// cache gives no duty for the later slots after the move.
    ///
    /// Part 2 uses a real `BnManager` as the beacon node of the service:
    /// - The first sign request (key 0) disables key 1.
    /// - The second sign request (key 2) revokes the only beacon node.
    ///
    /// Key 1 must make no cache lookup. Key 3 reads its fence after the
    /// revocation and must make no cache lookup. Only keys 0 and 2 sign.
    ///
    /// This guard must also pass on the base code (issue AC). For this
    /// reason, it checks only the sign requests and the cache lookups. After
    /// a move, the base code sends the POST, and this code does not
    /// (self-check F2).
    /// `no_subscription_post_after_a_revocation_during_the_sign_requests`
    /// checks the POST, the result and the fence reads after a move.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn test_concurrent_subscriptions_keep_the_per_sign_fence_and_store_gate() {
        let moved = ManyKeys::new(4, make_config(), Vec::new()).await;
        moved.service.validator_store.set_enabled(&moved.keys[1], false);
        let admission = Arc::clone(&moved.admission);
        moved.remote.on_sign(move || {
            admission.fetch_add(1, Ordering::SeqCst);
        });

        let _ = moved.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;

        assert_eq!(
            moved.remote.started(),
            [moved.keys[0]],
            "Part 1: only key 0 must sign: key 1 is disabled, and keys 2 and 3 are after the move."
        );
        assert_eq!(
            moved.service.selection_proofs.lookups(),
            1,
            "Part 1: only key 0 must make a cache lookup."
        );

        let mut f = ManyKeys::new(4, make_config(), Vec::new()).await;
        let config = bn_manager::BnManagerConfig::new(vec!["http://127.0.0.1:9".to_string()]);
        let manager = Arc::new(
            bn_manager::BnManager::for_test(config).expect("The beacon node manager must start."),
        );
        assert!(
            BeaconNodeClient::duty_fence(manager.as_ref()).is_ok(),
            "Before the call, the node must be admitted."
        );
        let (store, disabled) = (Arc::clone(&f.service.validator_store), f.keys[1]);
        f.remote.on_sign(move || store.set_enabled(&disabled, false));
        let revoker = Arc::clone(&manager);
        f.remote.on_sign(move || revoker.testing_revoke_admission(0));
        f.service.beacon = manager as Arc<dyn BeaconNodeClient>;

        let _ = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;

        assert_eq!(
            f.remote.started(),
            [f.keys[0], f.keys[2]],
            "Part 2: only key 0 and key 2 must sign: key 1 is disabled, and key 3 is after the revocation."
        );
        assert_eq!(
            f.service.selection_proofs.lookups(),
            2,
            "Part 2: the disabled key and the key after the revocation must make no cache lookup."
        );
    }

    /// Keys 0 to 3 have one duty each. The test reads the slots in sequence.
    /// The admission generation moves after the read of the first slot
    /// (key 0). Key 0 must
    /// not sign, because the call read its duty before the move. After the
    /// move, the cache gives no duty for the later slots. The call must
    /// return `RevokedInFlight` and not `Ok`. Then the runner step stays
    /// pending (Harper B1, #1043 R1).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn duties_read_before_a_revocation_do_not_sign() {
        let f = ManyKeys::new(4, make_config(), Vec::new()).await;
        let admission = Arc::clone(&f.admission);
        AFTER_SLOT_DUTIES.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |slot| {
                if slot == SUBSCRIBED_EPOCH * SLOTS_PER_EPOCH {
                    admission.fetch_add(1, Ordering::SeqCst);
                }
            }));
        });

        let outcome = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;
        AFTER_SLOT_DUTIES.with(|hook| hook.borrow_mut().take());

        assert!(
            f.remote.started().is_empty(),
            "The signer must get zero requests for these duties."
        );
        assert_eq!(f.service.selection_proofs.lookups(), 0, "No duty must make a cache lookup.");
        assert!(f.post_sizes().is_empty(), "The call must send no POST.");
        assert!(
            matches!(outcome, Err(OrchestratorError::Beacon(beacon::BeaconError::RevokedInFlight))),
            "With the duties read before the move, the call must return RevokedInFlight: {outcome:?}"
        );
    }

    /// RSA B3 (#1043 R1): Keys 0 to 3 have one duty each. The test reads the
    /// slots in sequence. The admission generation moves after the read of
    /// the last slot of the
    /// epoch. The call reads all 4 duties before the move, and each duty then
    /// fails its fence check. The call must return `RevokedInFlight` and not
    /// the `Ok` of a pass with nothing to send.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_revocation_after_the_last_duty_read_is_not_an_empty_pass() {
        let f = ManyKeys::new(4, make_config(), Vec::new()).await;
        let admission = Arc::clone(&f.admission);
        let last = (SUBSCRIBED_EPOCH + 1) * SLOTS_PER_EPOCH - 1;
        AFTER_SLOT_DUTIES.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |slot| {
                if slot == last {
                    admission.fetch_add(1, Ordering::SeqCst);
                }
            }));
        });
        let fences = f.mock.duty_fence_calls();

        let outcome = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;
        AFTER_SLOT_DUTIES.with(|hook| hook.borrow_mut().take());

        assert_eq!(
            f.mock.duty_fence_calls() - fences,
            4,
            "Each of the 4 duties must read its fence after the move."
        );
        assert!(
            f.remote.started().is_empty(),
            "The signer must get zero requests for the 4 duties."
        );
        assert!(f.post_starts().is_empty(), "The call must send no POST.");
        assert!(
            matches!(outcome, Err(OrchestratorError::Beacon(beacon::BeaconError::RevokedInFlight))),
            "When the move skips each duty, the call must return RevokedInFlight: {outcome:?}"
        );
    }

    /// `SUBSCRIPTION_CHUNK`: 512 subscriptions go in one POST, and 513 go in
    /// two POSTs.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn exactly_one_chunk_at_512() {
        for (count, sizes) in [(512, vec![512]), (513, vec![1, 512])] {
            let f = ManyKeys::new(count, make_config(), Vec::new()).await;

            let outcome = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;

            assert!(
                matches!(outcome, Ok(())),
                "With {count} duties, the call must return Ok: {outcome:?}"
            );
            assert_eq!(
                f.sorted_post_sizes(),
                sizes,
                "The sorted POST sizes for {count} duties must be {sizes:?}."
            );
            f.assert_each_duty_once(&f.posts(), &format!("The POSTs for {count} duties"));
        }
    }

    /// 2,000 duties make 4 chunks, and the second chunk gets a 503. The call
    /// also sends the other 3 chunks, and then it returns the 503. The retry
    /// uses the cached proofs. It must send only the refused chunk, because
    /// the beacon node accepted the other 3 chunks (self-check S5). The
    /// retry gets a 500 and returns it. After an eviction, and again after a
    /// move of the generation, a pass must send each chunk. The third chunk
    /// of the pass after the eviction gets a 503.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn subscription_chunk_failure_tries_every_chunk_then_errs() {
        let answers = vec![
            Ok(()),
            refused(503, "unavailable"),
            Ok(()),
            Ok(()),
            refused(500, "first"),
            Ok(()),
            Ok(()),
            refused(503, "last"),
        ];
        let f = ManyKeys::new(2_000, make_config(), answers).await;

        let outcome = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;
        let first_posts = f.posts();
        let first_signs = f.remote.started().len();
        let cache = (f.service.selection_proofs.len(), f.service.selection_proofs.in_flight_len());
        let retry = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;

        assert_eq!(
            first_posts.iter().map(Vec::len).collect::<Vec<_>>(),
            [512, 512, 512, 464],
            "The call must send all 4 chunks, also the 2 after the 503."
        );
        f.assert_each_duty_once(&first_posts, "The 4 POSTs of the first pass");
        assert!(
            matches!(
                &outcome,
                Err(OrchestratorError::Beacon(beacon::BeaconError::ApiError { status: 503, message }))
                    if message == "unavailable"
            ),
            "The call must return the 503 of the second chunk: {outcome:?}"
        );
        assert_eq!(first_signs, 2_000, "The first pass must sign one proof for each duty.");
        assert_eq!(
            cache,
            (2_000, 0),
            "After the failed pass, the cache must hold 2,000 ready proofs and no proof in flight."
        );
        let mut resent = f.posts()[4..].concat();
        resent.sort();
        let mut refused_chunk = first_posts[1].clone();
        refused_chunk.sort();
        assert!(
            resent == refused_chunk,
            "The retry must send only the 512 duties of the refused chunk (self-check S5)."
        );
        assert!(
            matches!(
                &retry,
                Err(OrchestratorError::Beacon(beacon::BeaconError::ApiError { status: 500, message }))
                    if message == "first"
            ),
            "The retry must return the 500 of its POST: {retry:?}"
        );

        f.service.evict_selection_proofs_before(SUBSCRIBED_EPOCH * SLOTS_PER_EPOCH);
        let evicted = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;
        f.assert_each_duty_once(&f.posts()[5..], "After the eviction, the 4 POSTs");
        assert!(
            matches!(
                &evicted,
                Err(OrchestratorError::Beacon(beacon::BeaconError::ApiError { status: 503, message }))
                    if message == "last"
            ),
            "After the eviction, the call must return the 503 of the third chunk: {evicted:?}"
        );

        f.admission.fetch_add(1, Ordering::SeqCst);
        let fetch = f.service.duty_tracker.fetch_duties_for_epoch(SUBSCRIBED_EPOCH).await;
        fetch.expect("The duty fetch after the move must return the duties.");
        let moved = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;
        f.assert_each_duty_once(&f.posts()[9..], "After the move, the 4 POSTs");
        assert!(matches!(moved, Ok(())), "After the move, the call must return Ok: {moved:?}");
        assert_eq!(f.remote.started().len(), 2_000, "The retries must make no new sign request.");
    }

    /// Self-check S5 (#1043 R1): 8,193 duties make 17 chunks in 5 groups of
    /// a maximum of 4, and each POST takes 2.9 s. The runner bound
    /// `timeouts.duty_fetch` (10 s) stops the first pass of the subscription
    /// step after the beacon node accepts 12 chunks. The next pass must send
    /// only the other 2,049 subscriptions, in 5 chunks. Then the last chunk
    /// gets to the beacon node, and a third pass sends no POST.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_runner_retry_sends_the_chunks_after_the_runner_bound() {
        let method = bn_manager::MockMethod::SubmitBeaconCommitteeSubscriptions;
        let f = ManyKeys::with_mock(8_193, make_config(), Vec::new(), |mock| {
            mock.with_method_delay(method, Duration::from_millis(2_900))
        })
        .await;
        let ManyKeys { service, posts, .. } = f;
        let service = Arc::new(service);
        let runner = crate::orchestrator::epoch_boundary::EpochBoundaryRunner::new(
            Arc::clone(&service),
            Arc::new(signer::CircuitBreakerState::new(3, 5)),
            Arc::clone(&service.duty_tracker),
            service.config.timeouts.clone(),
            None,
            Arc::clone(&service.config.fork_schedule),
            Arc::clone(&service.pubkey_map),
            Arc::clone(&service.validator_store),
            service.config.genesis_validators_root,
            service.metrics.clone(),
        );
        let sizes = |from: usize| -> Vec<usize> {
            let mut sizes: Vec<usize> = posts.lock()[from..].iter().map(Vec::len).collect();
            sizes.sort_unstable();
            sizes
        };

        runner.run_pending(32).await;
        assert_eq!(
            sizes(0),
            [512; 12],
            "The runner bound must stop the first pass after 12 accepted chunks."
        );
        runner.run_pending(33).await;
        assert_eq!(
            sizes(12),
            [1, 512, 512, 512, 512],
            "The next pass must send only the other 2,049 subscriptions, in 5 chunks."
        );
        runner.run_pending(34).await;

        let sent: Vec<(String, String)> = posts.lock().iter().flatten().cloned().collect();
        let duties: std::collections::HashSet<&(String, String)> = sent.iter().collect();
        assert_eq!(
            (sent.len(), duties.len()),
            (8_193, 8_193),
            "After the third pass, the POSTs must contain each of the 8,193 duties one time."
        );
    }

    /// The sign request of the first duty waits until the test releases it.
    /// The other 31 requests of the first group complete after 2 ms. The 8
    /// later requests must start while the first request waits.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn subscription_sign_requests_do_not_wait_for_a_held_request() {
        let f = ManyKeys::new(40, make_config(), Vec::new()).await;
        let release = f.remote.hold_next();
        let mut pass = std::pin::pin!(f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH));

        for round in 1..=4 {
            let early = tokio::time::timeout(Duration::from_millis(2), pass.as_mut()).await;
            assert!(early.is_err(), "In round {round}, the call must wait for the held request.");
        }

        assert_eq!(
            f.remote.started().len(),
            40,
            "All 40 sign requests must start while the first request waits."
        );
        release.send(()).expect("The held request must wait for the release.");
        let outcome = pass.await;
        assert!(
            matches!(outcome, Ok(())),
            "After the release, the call must return Ok: {outcome:?}"
        );
        f.assert_each_duty_once(&f.posts(), "The POST");
    }

    /// The second of 4 POSTs waits for more than `timeouts.preparation`
    /// (3 s), and the fourth POST gets a 503. The call must send each chunk.
    /// It must return the timeout of the second chunk. That is the first
    /// failure in the sequence of the chunks, and not the first failure in
    /// time.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_timed_out_subscription_chunk_does_not_stop_the_later_chunks() {
        let answers = vec![Ok(()), Ok(()), refused(503, "fourth")];
        let hold = [Duration::ZERO, Duration::from_secs(4)];
        let method = bn_manager::MockMethod::SubmitBeaconCommitteeSubscriptions;
        let f = ManyKeys::with_mock(2_000, make_config(), answers, |mock| {
            mock.with_call_delays(method, hold)
        })
        .await;

        let outcome = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;

        assert_eq!(f.post_starts().len(), 4, "The call must start all 4 POSTs.");
        assert_eq!(
            f.post_sizes(),
            [512, 512, 464],
            "The beacon node must answer the first, third and fourth POSTs."
        );
        assert!(
            matches!(
                outcome,
                Err(OrchestratorError::OperationTimedOut { operation: "committee_subscription" })
            ),
            "The call must return the timeout of the second chunk: {outcome:?}"
        );
    }

    /// Each POST waits 2 s, less than `timeouts.preparation` (3 s). The 4
    /// POSTs must start at the same time. Then a runner bound of 3 s does not
    /// stop a later chunk before it starts (self-check F1).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn slow_subscription_posts_start_at_the_same_time() {
        let method = bn_manager::MockMethod::SubmitBeaconCommitteeSubscriptions;
        let f = ManyKeys::with_mock(2_000, make_config(), Vec::new(), |mock| {
            mock.with_method_delay(method, Duration::from_secs(2))
        })
        .await;

        let pass = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH);
        let outcome = tokio::time::timeout(Duration::from_secs(3), pass).await;

        let starts = f.post_starts();
        assert_eq!(starts.len(), 4, "All 4 POSTs must start in the runner bound of 3 s.");
        assert!(
            starts.iter().all(|start| *start == starts[0]),
            "The 4 POSTs must start at the same time: {starts:?}"
        );
        assert!(
            matches!(outcome, Ok(Ok(()))),
            "The call must return Ok in the runner bound of 3 s: {outcome:?}"
        );
        f.assert_each_duty_once(&f.posts(), "The 4 POSTs");
    }

    /// RSA B4 (#1043 R1): 2,049 duties make 5 chunks, and each POST takes
    /// 2 s. A maximum of 4 chunk POSTs can be in flight at the same time. The
    /// first 4 POSTs must start at the same time, and the fifth POST must
    /// start when the first 4 POSTs end.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn subscription_chunk_posts_in_flight_stay_at_the_cap() {
        let method = bn_manager::MockMethod::SubmitBeaconCommitteeSubscriptions;
        let f = ManyKeys::with_mock(2_049, make_config(), Vec::new(), |mock| {
            mock.with_method_delay(method, Duration::from_secs(2))
        })
        .await;

        let outcome = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;

        let starts = f.post_starts();
        let first = starts.first().copied().expect("The call must start a POST.");
        let offsets: Vec<Duration> = starts.iter().map(|start| *start - first).collect();
        let (wave_1, wave_2) = (Duration::ZERO, Duration::from_secs(2));
        assert_eq!(
            offsets,
            [wave_1, wave_1, wave_1, wave_1, wave_2],
            "A maximum of 4 chunk POSTs must be in flight. The fifth POST must start when the first 4 end."
        );
        assert!(matches!(outcome, Ok(())), "The call must return Ok: {outcome:?}");
        f.assert_each_duty_once(&f.posts(), "The 5 POSTs");
    }

    /// RSA B4 and self-check F2 (#1043 R1): 2,049 duties make 5 chunks, and
    /// each POST takes 2 s. The admission generation moves 1 s after the call
    /// starts, while the first 4 POSTs are in flight. The fifth chunk starts
    /// after the move. It must start no POST, and the call must return
    /// `RevokedInFlight`.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_chunk_that_waits_for_the_cap_does_not_post_after_a_revocation() {
        let method = bn_manager::MockMethod::SubmitBeaconCommitteeSubscriptions;
        let f = ManyKeys::with_mock(2_049, make_config(), Vec::new(), |mock| {
            mock.with_method_delay(method, Duration::from_secs(2))
        })
        .await;
        let admission = Arc::clone(&f.admission);
        let revoke = async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            admission.fetch_add(1, Ordering::SeqCst);
        };

        let pass = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH);
        let (outcome, ()) = tokio::join!(pass, revoke);

        assert_eq!(f.post_starts().len(), 4, "The fifth chunk must start no POST after the move.");
        assert!(
            matches!(outcome, Err(OrchestratorError::Beacon(beacon::BeaconError::RevokedInFlight))),
            "The call must return RevokedInFlight for the fifth chunk: {outcome:?}"
        );
    }

    /// Each of the 4 duties reads and checks its own fence. Then the
    /// admission generation moves at the start of the last sign request. The
    /// 4 sign requests are in flight at the move. The signer checks the
    /// admission again after each backend sign (PR #1046). For this reason,
    /// their proofs must go into no cache entry (RSA B1, #1043 R1). The call
    /// must send no POST, and it must return `RevokedInFlight` (self-check
    /// F2). A retry with
    /// duties read after the move must sign the 4 proofs again and send
    /// them. Part 2 does the same move with a real `BnManager`.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn no_subscription_post_after_a_revocation_during_the_sign_requests() {
        let f = ManyKeys::new(4, make_config(), Vec::new()).await;
        for _ in 0..3 {
            f.remote.on_sign(|| {});
        }
        let admission = Arc::clone(&f.admission);
        f.remote.on_sign(move || {
            admission.fetch_add(1, Ordering::SeqCst);
        });
        let fences = f.mock.duty_fence_calls();

        let outcome = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;

        assert_eq!(f.remote.started(), f.keys, "Each of the 4 duties must sign before the move.");
        assert_eq!(
            f.mock.duty_fence_calls() - fences,
            4,
            "Each of the 4 duties must read its own fence (self-check F4)."
        );
        assert!(f.post_starts().is_empty(), "No POST must start after the move.");
        assert!(
            matches!(outcome, Err(OrchestratorError::Beacon(beacon::BeaconError::RevokedInFlight))),
            "The call must return RevokedInFlight: {outcome:?}"
        );
        let cache = (f.service.selection_proofs.len(), f.service.selection_proofs.in_flight_len());
        assert_eq!(
            cache,
            (0, 0),
            "The cache must hold no proof from a sign request in flight at the move."
        );

        let fetch = f.service.duty_tracker.fetch_duties_for_epoch(SUBSCRIBED_EPOCH).await;
        fetch.expect("The duty fetch after the move must return the duties.");
        let retry = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;

        assert!(matches!(retry, Ok(())), "The retry must return Ok: {retry:?}");
        f.assert_each_duty_once(&f.posts(), "The POST of the retry");
        assert_eq!(f.remote.started().len(), 8, "The retry must sign the 4 proofs again.");

        let mut real = ManyKeys::new(4, make_config(), Vec::new()).await;
        let config = bn_manager::BnManagerConfig::new(vec!["http://127.0.0.1:9".to_string()]);
        let manager = Arc::new(
            bn_manager::BnManager::for_test(config).expect("The beacon node manager must start."),
        );
        for _ in 0..3 {
            real.remote.on_sign(|| {});
        }
        let revoker = Arc::clone(&manager);
        real.remote.on_sign(move || revoker.testing_revoke_admission(0));
        real.service.beacon = manager as Arc<dyn BeaconNodeClient>;

        let outcome = real.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;

        assert_eq!(
            real.remote.started(),
            real.keys,
            "Part 2: each of the 4 duties must sign before the revocation."
        );
        assert!(
            matches!(
                outcome,
                Err(OrchestratorError::Beacon(bn_manager::BeaconError::RevokedInFlight))
            ),
            "Part 2: the call must return RevokedInFlight, not the NoAdmittedNode of a POST: {outcome:?}"
        );
    }

    /// RSA B1 (#1043 R1): Keys 0 to 3 have one duty each. The test reads the
    /// slots in sequence. The store disables key 1 at the start of the
    /// backend sign of key 1, after the start check of the signer (PR #1046).
    /// The proof of key 1 must go into no cache entry and no POST. The POST
    /// contains the other 3 duties. For a revocation during the sign
    /// requests, see
    /// `no_subscription_post_after_a_revocation_during_the_sign_requests`.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_sign_in_flight_at_a_store_disable_gives_no_proof() {
        let f = ManyKeys::new(4, make_config(), Vec::new()).await;
        let (store, key) = (Arc::clone(&f.service.validator_store), f.keys[1]);
        f.remote.on_sign(|| {});
        f.remote.on_sign(move || store.set_enabled(&key, false));

        let outcome = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;

        assert_eq!(f.remote.started(), f.keys, "Each of the 4 duties must start a sign request.");
        let mut sent: Vec<(String, String)> = f.posts().into_iter().flatten().collect();
        sent.sort();
        let expected: Vec<(String, String)> =
            [0, 2, 3].into_iter().map(|i| (i.to_string(), duty_slot(i).to_string())).collect();
        assert_eq!(
            sent, expected,
            "The POST must not contain the duty of key 1, which the store disabled during its sign request."
        );
        assert_eq!(
            f.service.selection_proofs.slots(),
            std::collections::BTreeSet::from([duty_slot(0), duty_slot(2), duty_slot(3)]),
            "The cache must hold the proofs of keys 0, 2 and 3, and no proof of key 1."
        );
        assert!(matches!(outcome, Ok(())), "The call must return Ok: {outcome:?}");
    }

    /// Harper B2 and self-check S7 (#1043 R1): each chunk POST must give the
    /// beacon node the watch that the caller read before the duty reads. The
    /// beacon node then checks that watch again before each HTTP attempt.
    /// The test gives the call a watch on its own generation counter, and the
    /// beacon node does not know that counter. A new watch from the beacon
    /// node for each chunk fails the check. 513 duties make 2 chunks.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn each_subscription_chunk_post_gives_the_pass_watch_to_the_beacon_node() {
        let f = ManyKeys::new(513, make_config(), Vec::new()).await;
        let generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let pass_watch = beacon::DutyFence::at(0, Arc::clone(&generation));

        let pass = f.service.submit_committee_subscriptions_under(SUBSCRIBED_EPOCH, &pass_watch);
        let outcome = pass.await;
        let watches = f.mock.subscription_watches();

        assert!(matches!(outcome, Ok(())), "The call must return Ok: {outcome:?}");
        assert_eq!(
            watches.len(),
            2,
            "Each of the 2 chunk POSTs must give a duty watch to the beacon node."
        );
        assert!(
            watches.iter().all(|watch| watch
                .generation()
                .is_some_and(|counter| Arc::ptr_eq(&counter, &generation))),
            "Each chunk POST must give the watch that the caller read before the duty reads."
        );
    }

    type Fields = std::collections::BTreeMap<String, String>;

    /// Records the fields of each WARN event, `message` too.
    #[derive(Clone, Default)]
    struct Warns(Arc<parking_lot::Mutex<Vec<Fields>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Warns {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if *event.metadata().level() == tracing::Level::WARN {
                let mut fields = Fields::new();
                event.record(&mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                    fields.insert(field.name().to_string(), format!("{value:?}"));
                });
                self.0.lock().push(fields);
            }
        }
    }

    /// A duty has an invalid public key and gets no subscription. The call
    /// must log one WARN event with the slot and the validator index of that
    /// duty (self-check F7).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_subscription_duty_with_an_invalid_public_key_logs_a_warn() {
        use tracing_subscriber::layer::SubscriberExt;

        let duty = |epoch: u64| beacon::AttesterDuty {
            pubkey: "0xzz".to_string(),
            validator_index: "1".to_string(),
            committee_index: "0".to_string(),
            committee_length: "8".to_string(),
            committees_at_slot: "1".to_string(),
            validator_committee_index: "0".to_string(),
            slot: (epoch * SLOTS_PER_EPOCH + 1).to_string(),
        };
        let mock = bn_manager::MockBeaconNodeClient::new().with_get_attester_duties(
            move |epoch, _indices| {
                Ok(beacon::DependentRootResponse {
                    dependent_root: "0xdeproot".into(),
                    execution_optimistic: false,
                    data: vec![duty(epoch)],
                })
            },
        );
        let service = build_service_with_mock(Arc::new(mock), make_config());
        let fetch = service.duty_tracker.fetch_duties_for_epoch(1).await;
        fetch.expect("The duty fetch must return the duty.");
        let warns = Warns::default();
        let subscriber = tracing_subscriber::registry().with(warns.clone());
        let _log = tracing::subscriber::set_default(subscriber);

        let outcome = service.submit_committee_subscriptions(1).await;

        assert!(
            matches!(outcome, Ok(())),
            "With nothing to send, the call must return Ok: {outcome:?}"
        );
        let expected = Fields::from([
            (
                "message".to_string(),
                "Skipping committee subscription: the duty has an invalid public key".to_string(),
            ),
            ("slot".to_string(), "33".to_string()),
            ("validator_index".to_string(), "1".to_string()),
        ]);
        assert_eq!(
            *warns.0.lock(),
            [expected],
            "The call must log one WARN event with the slot and the validator index of the duty."
        );
    }

    /// Harper N3 and self-check S7 (#1043 R1): `timeouts.preparation` is
    /// 5 s, and not the default of 3 s. One subscription POST takes exactly
    /// 5 s in the first pass. The same POST takes 1 ms more in the second
    /// pass. The first POST must not time out, and the second POST must time
    /// out.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn subscription_post_uses_the_configured_preparation_timeout() {
        let bound = Duration::from_secs(5);
        let timeouts = bn_manager::OperationTimeouts { preparation: bound, ..Default::default() };
        let config = make_config().with_timeouts(timeouts);
        let method = bn_manager::MockMethod::SubmitBeaconCommitteeSubscriptions;
        let delays = [bound, bound + Duration::from_millis(1)];
        let f = ManyKeys::with_mock(1, config, Vec::new(), |mock| {
            mock.with_call_delays(method, delays)
        })
        .await;

        let at_bound = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;
        let past_bound = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;

        assert!(
            matches!(at_bound, Ok(())),
            "A POST that takes timeouts.preparation must not time out: {at_bound:?}"
        );
        assert!(
            matches!(
                past_bound,
                Err(OrchestratorError::OperationTimedOut { operation: "committee_subscription" })
            ),
            "A POST that takes 1 ms more than timeouts.preparation must time out: {past_bound:?}"
        );
    }

    /// Harper N3 (#1043 R1): the beacon node gives a duty for local key 0
    /// and a duty for key 1. Key 1 is not in the local key map. The call must
    /// skip the duty of key 1: key 1 gets no sign request and no
    /// subscription.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn subscription_skips_a_duty_for_an_unknown_public_key() {
        let f = ManyKeys::new(2, make_config(), Vec::new()).await;
        f.service.pubkey_map.write().remove(&f.keys[1]);

        let outcome = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;

        assert!(matches!(outcome, Ok(())), "The call must return Ok: {outcome:?}");
        assert_eq!(f.remote.started(), [f.keys[0]], "Only the local key 0 must sign.");
        assert_eq!(
            f.posts(),
            [vec![("0".to_string(), duty_slot(0).to_string())]],
            "The POST must contain only the duty of the local key 0."
        );
    }

    // ──────────────────────────────────────────────────────────────────────────
    // #1040: a subscription that waits for the selection proof of an owner
    // ──────────────────────────────────────────────────────────────────────────

    use crate::orchestrator::selection_proofs::test_support::{
        finished_output, join_bounded, spawn_get_or_sign, wait_until, CacheResult, Gate, SignProbe,
    };

    /// The result of [`pass_behind_an_owner`].
    struct OwnerWait {
        /// The result of the subscription call.
        outcome: Result<(), OrchestratorError>,
        /// `true` when the call waited for the owner.
        waited: bool,
        /// The result of the owner. `None` when the owner did not finish.
        owner: Option<CacheResult>,
        /// The proof that the owner signs.
        proof: crypto::Signature,
    }

    impl OwnerWait {
        /// Whether the owner completed with its proof.
        fn owner_completed(&self) -> bool {
            matches!(&self.owner, Some(Ok(proof)) if *proof == self.proof)
        }
    }

    /// An aggregation owner starts the selection-proof sign of key 0 and
    /// holds it. Then one subscription call starts for the epoch of the duty
    /// of key 0. When the call waits for the owner, `during_wait` runs. Then
    /// the owner completes.
    async fn pass_behind_an_owner(f: &ManyKeys, during_wait: impl FnOnce()) -> OwnerWait {
        let gate = Gate::new();
        let probe = SignProbe::new(&gate);
        let cache = Arc::clone(&f.service.selection_proofs);
        let owner = spawn_get_or_sign(&cache, (duty_slot(0), f.keys[0]), probe.sign());
        assert!(wait_until(|| probe.calls() == 1).await, "The owner must start its sign.");
        let release = async {
            let waited = wait_until(|| cache.waiter_registrations() == 1).await;
            during_wait();
            gate.open();
            waited
        };

        let pass = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH);
        let (outcome, waited) = tokio::join!(pass, release);
        let handles = [owner];
        let _ = join_bounded(&handles).await;
        let [owner] = handles;
        OwnerWait { outcome, waited, owner: finished_output(owner).await, proof: probe.proof() }
    }

    /// Whether the accepted set of [`SUBSCRIBED_EPOCH`] holds no subscription.
    fn accepts_nothing(service: &DutyManagementService) -> bool {
        let accepted = service.accepted_subscriptions.lock();
        accepted.get(&SUBSCRIBED_EPOCH).is_none_or(|(_, keys)| keys.is_empty())
    }

    /// #1040 (from #1038 R1 N1): an aggregation owner holds the
    /// selection-proof sign of key 0. The subscription of key 0 waits for
    /// that owner and does not sign. The admission generation moves during
    /// the wait. Then the owner completes. The call read the duty before the
    /// move. Thus no POST must carry that assignment, and the accepted set
    /// must not hold it. The call must return `RevokedInFlight`. Then the
    /// runner step stays pending (Harper B1). A retry with the duties read
    /// after the move must POST the assignment one time.
    ///
    /// Part 2 does the same revocation on a real `BnManager`. The per-duty
    /// fence and the revocation watch of the manager read one generation
    /// counter.
    ///
    /// This test passes on the base code of #1040 too. The duty watch of the
    /// call moves with each per-duty fence, and each POST checks that watch.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_revocation_during_the_wait_for_an_owner_sends_no_stale_subscription() {
        let f = ManyKeys::new(1, make_config(), Vec::new()).await;
        let admission = Arc::clone(&f.admission);

        let wait = pass_behind_an_owner(&f, move || {
            admission.fetch_add(1, Ordering::SeqCst);
        })
        .await;

        assert!(wait.waited, "The subscription must wait for the owner.");
        assert!(
            wait.owner_completed(),
            "The owner must complete with its proof after the move: {:?}",
            wait.owner
        );
        assert!(
            f.remote.started().is_empty(),
            "The subscription must not sign. It must use the proof of the owner."
        );
        assert!(
            f.posts().is_empty(),
            "No POST must carry the assignment of the duty read before the move."
        );
        assert!(
            matches!(
                wait.outcome,
                Err(OrchestratorError::Beacon(beacon::BeaconError::RevokedInFlight))
            ),
            "The call must return RevokedInFlight. Then the runner step stays pending: {:?}",
            wait.outcome
        );
        assert!(
            accepts_nothing(&f.service),
            "The accepted set must not hold the assignment of the duty read before the move."
        );

        let fetch = f.service.duty_tracker.fetch_duties_for_epoch(SUBSCRIBED_EPOCH).await;
        fetch.expect("The duty fetch after the move must return the duties.");
        let retry = f.service.submit_committee_subscriptions(SUBSCRIBED_EPOCH).await;

        assert!(matches!(retry, Ok(())), "The retry must return Ok: {retry:?}");
        assert_eq!(
            f.posts(),
            [vec![("0".to_string(), duty_slot(0).to_string())]],
            "The retry must POST the assignment of the duty read after the move one time."
        );
        assert!(
            f.remote.started().is_empty(),
            "The retry must use the cached proof of the owner and must not sign."
        );

        let mut real = ManyKeys::new(1, make_config(), Vec::new()).await;
        let config = bn_manager::BnManagerConfig::new(vec!["http://127.0.0.1:9".to_string()]);
        let manager = Arc::new(
            bn_manager::BnManager::for_test(config).expect("The beacon node manager must start."),
        );
        assert!(
            BeaconNodeClient::duty_fence(manager.as_ref()).is_ok(),
            "Part 2: before the call, the node must be admitted."
        );
        let revoker = Arc::clone(&manager);
        real.service.beacon = manager as Arc<dyn BeaconNodeClient>;

        let wait = pass_behind_an_owner(&real, move || revoker.testing_revoke_admission(0)).await;

        assert!(wait.waited, "Part 2: the subscription must wait for the owner.");
        assert!(
            wait.owner_completed(),
            "Part 2: the owner must complete with its proof after the revocation: {:?}",
            wait.owner
        );
        assert!(real.remote.started().is_empty(), "Part 2: the subscription must not sign.");
        assert!(
            matches!(
                wait.outcome,
                Err(OrchestratorError::Beacon(bn_manager::BeaconError::RevokedInFlight))
            ),
            "Part 2: the call must return RevokedInFlight: {:?}",
            wait.outcome
        );
        assert!(
            accepts_nothing(&real.service),
            "Part 2: the accepted set must not hold the assignment of the duty read before the revocation."
        );
    }

    /// Guard for #1040: no revocation occurs during the wait. The
    /// subscription of key 0 must use the proof of the owner and must not
    /// sign. The call must POST the assignment of key 0 one time and return
    /// `Ok`.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_subscription_that_waits_for_an_owner_posts_once() {
        let f = ManyKeys::new(1, make_config(), Vec::new()).await;

        let wait = pass_behind_an_owner(&f, || {}).await;

        assert!(wait.waited, "The subscription must wait for the owner.");
        assert!(wait.owner_completed(), "The owner must complete with its proof: {:?}", wait.owner);
        assert!(
            f.remote.started().is_empty(),
            "The subscription must not sign. It must use the proof of the owner."
        );
        assert!(matches!(wait.outcome, Ok(())), "The call must return Ok: {:?}", wait.outcome);
        assert_eq!(
            f.posts(),
            [vec![("0".to_string(), duty_slot(0).to_string())]],
            "The call must POST the assignment of key 0 one time."
        );
    }
}
